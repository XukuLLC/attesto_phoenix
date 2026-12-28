defmodule AttestoPhoenix.CredentialIssuer do
  @moduledoc false

  import AttestoPhoenix.Controller.OID4VCIHelpers, only: [maybe_put_option: 3]

  alias Attesto.{
    CredentialEncryption,
    CredentialProof,
    CredentialRequest,
    CredentialResponse,
    JWS,
    Key,
    MapParams,
    Mdoc,
    SdJwtVc,
    SigningAlg
  }

  alias AttestoPhoenix.{Callback, Config}

  require Logger

  @sd_jwt_vc_formats ~w(dc+sd-jwt)
  @credential_formats @sd_jwt_vc_formats ++ ["jwt_vc_json", "mso_mdoc"]
  @credential_configuration_ids_claim "credential_configuration_ids"
  # The bound `Attesto.CredentialProof` applies; a proof header may carry a
  # key attestation JWT.
  @max_proof_bytes 256 * 1_024
  @mdoc_signing_key_error "mso_mdoc issuance requires an EC P-256 (ES256) VC signing key."
  @invalid_builder_result_warning "AttestoPhoenix credential builder returned an invalid result; credential issuance denied"
  @builder_failure "AttestoPhoenix credential builder callback failed"
  @deferred_builder_failure "AttestoPhoenix deferred credential builder callback failed"
  @invalid_deferred_builder_result_warning "AttestoPhoenix deferred credential builder returned an invalid result; credential issuance denied"
  @nonce_consume_failure "c_nonce_store consume/1 must return :ok or {:error, reason}"
  @nonce_validity_failure "c_nonce_store valid?/1 must return true or false"

  @doc """
  Complete a deferred OID4VCI credential request for an authenticated wallet,
  returning `{:ok, response_map, response_encryption}` or
  `{:error, error_code, error_description}`.
  """
  @spec issue_deferred_request(Config.t(), map(), map(), keyword()) ::
          {:ok, map(), map() | nil} | {:error, String.t(), String.t()}
  def issue_deferred_request(%Config{} = config, claims, request, opts \\ [])
      when is_map(claims) and is_map(request) and is_list(opts) do
    encrypted_request? = Keyword.get(opts, :encrypted_request?, false)

    with {:ok, parsed} <- CredentialEncryption.parse_deferred_request(request),
         :ok <- check_response_encryption(config, parsed.response_encryption, encrypted_request?),
         {:ok, deferred} <- build_deferred_credential(config, claims["sub"], parsed.transaction_id),
         :ok <- deferred_entitled?(claims, deferred.credential_configuration_id),
         {:ok, credential} <-
           issue(
             config,
             claims["sub"],
             deferred.credential_configuration_id,
             deferred.holder_jwk,
             deferred.credential
           ) do
      {:ok, CredentialResponse.build(credential), parsed.response_encryption}
    else
      {:error, :missing_transaction_id} ->
        {:error, "invalid_credential_request", "transaction_id is required"}

      {:error, :invalid_credential_response_encryption} ->
        {:error, "invalid_encryption_parameters", "Invalid Credential Response encryption parameters."}

      {:error, :invalid_encryption_parameters, description} ->
        {:error, "invalid_encryption_parameters", description}

      {:error, :issuance_pending} ->
        {:error, "issuance_pending", "The credential is not yet ready."}

      {:error, _reason} ->
        {:error, "invalid_credential_request", "credential unavailable"}
    end
  end

  @doc """
  Validate an OID4VCI credential request, verify holder-key proof(s), consume
  the `c_nonce`, and issue the holder-bound credential(s) as a conn-free
  response map paired with optional validated `response_encryption` parameters.
  """
  @spec issue_request(Config.t(), map(), map(), keyword()) ::
          {:ok, map(), map() | nil}
          | {:error, :not_entitled}
          | {:error, String.t(), String.t()}
  def issue_request(%Config{} = config, claims, request, opts \\ [])
      when is_map(claims) and is_map(request) and is_list(opts) do
    encrypted_request? = Keyword.get(opts, :encrypted_request?, false)
    parsed_request = Callback.map_value(%{result: CredentialRequest.parse(request)}, :result)

    with {:ok, parsed} <- parsed_request,
         :ok <- check_response_encryption(config, parsed.response_encryption, encrypted_request?),
         {:ok, credential_configuration_id} <- selector(parsed.selector),
         :ok <- entitled?(claims, parsed.selector, credential_configuration_id),
         {:ok, holder_jwks} <- verify_proofs(config, claims, parsed.proofs, credential_configuration_id),
         {:ok, credentials} <-
           build_credentials(config, claims["sub"], credential_configuration_id, holder_jwks) do
      {:ok, CredentialResponse.build(credentials), parsed.response_encryption}
    else
      {:error, :not_entitled} ->
        {:error, :not_entitled}

      {:error, :unknown_credential_configuration} ->
        # OID4VCI §8.3.1: the request names a credential_configuration_id the
        # access token was not granted (or the issuer does not support).
        {:error, "unknown_credential_configuration",
         "The access token does not authorize the requested credential_configuration_id."}

      {:error, :unknown_credential_identifier} ->
        # OID4VCI §8.3.1: the request names a credential_identifier that was not
        # returned in this access token's authorization_details.
        {:error, "unknown_credential_identifier",
         "The access token does not authorize the requested credential_identifier."}

      {:error, :invalid_nonce, description} ->
        {:error, "invalid_nonce", description}

      {:error, :invalid_proof, description} ->
        {:error, "invalid_proof", description}

      {:error, :invalid_credential_request, description} ->
        {:error, "invalid_credential_request", description}

      {:error, :invalid_credential_response_encryption} ->
        {:error, "invalid_encryption_parameters", "Invalid Credential Response encryption parameters."}

      {:error, :invalid_encryption_parameters, description} ->
        {:error, "invalid_encryption_parameters", description}

      {:error, :invalid_mdoc_signing_key} ->
        {:error, "invalid_credential_request", @mdoc_signing_key_error}

      {:error, :unavailable_credential} ->
        {:error, "invalid_credential_request", "credential unavailable"}

      {:error, _reason} ->
        {:error, "invalid_credential_request", "Invalid credential request."}
    end
  end

  @spec issue(Config.t(), String.t(), String.t(), map(), map()) ::
          {:ok, String.t()} | {:error, atom()}
  def issue(%Config{} = config, subject, credential_configuration_id, holder_jwk, result)
      when is_binary(subject) and subject != "" and is_binary(credential_configuration_id) and
             credential_configuration_id != "" and is_map(holder_jwk) and is_map(result) do
    with {:ok, configuration} <- credential_configuration(config, credential_configuration_id),
         {:ok, holder_jwk} <- public_holder_jwk(holder_jwk),
         format when is_binary(format) <- configuration_value(configuration, :format),
         :ok <- validate_holder_for_format(holder_jwk, format) do
      issue_format(config, subject, format, configuration, holder_jwk, result)
    else
      {:error, _reason} = error -> error
      _invalid -> {:error, :invalid_credential}
    end
  rescue
    _error -> {:error, :invalid_credential}
  catch
    _kind, _reason -> {:error, :invalid_credential}
  end

  def issue(%Config{}, _subject, _credential_configuration_id, _holder_jwk, _result), do: {:error, :invalid_credential}

  @doc false
  @spec validate_configuration(Config.t(), String.t()) :: :ok | {:error, atom()}
  def validate_configuration(%Config{} = config, credential_configuration_id)
      when is_binary(credential_configuration_id) and credential_configuration_id != "" do
    with {:ok, configuration} <- credential_configuration(config, credential_configuration_id),
         format when format in @credential_formats <-
           configuration_value(configuration, :format) do
      :ok
    else
      {:error, _reason} = error -> error
      _invalid -> {:error, :unsupported_credential_format}
    end
  end

  def validate_configuration(%Config{}, _credential_configuration_id),
    do: {:error, :unsupported_credential_configuration}

  defp issue_format(config, _subject, format, _configuration, holder_jwk, %{vct: vct, claims: claims} = result)
       when format in @sd_jwt_vc_formats and is_binary(vct) and vct != "" and is_map(claims) do
    with :ok <- validate_optional_numeric_dates(result) do
      credential =
        SdJwtVc.issue(
          [iss: config.issuer, vct: vct, keystore: Config.vc_keystore(config)],
          [claims: claims, cnf: %{"jwk" => holder_jwk}, typ: format]
          |> maybe_put_option(:x5c, Config.vc_signing_x5c(config))
          |> maybe_put_option(:iat, Map.get(result, :issued_at))
          |> maybe_put_option(:exp, Map.get(result, :valid_until))
          |> maybe_put_option(:nbf, Map.get(result, :valid_from))
        )

      {:ok, credential}
    end
  end

  defp issue_format(
         config,
         subject,
         "jwt_vc_json",
         _configuration,
         holder_jwk,
         %{credential_type: credential_type, claims: claims} = result
       )
       when is_binary(credential_type) and credential_type != "" and is_map(claims) do
    with :ok <- validate_optional_numeric_dates(result) do
      credential =
        Attesto.JwtVc.issue(
          [iss: config.issuer, sub: subject, keystore: Config.vc_keystore(config)],
          [
            type: ["VerifiableCredential", credential_type],
            claims: claims,
            cnf: %{"jwk" => holder_jwk}
          ]
          |> maybe_put_option(:exp, Map.get(result, :valid_until))
          |> maybe_put_option(:nbf, Map.get(result, :valid_from))
        )

      {:ok, credential}
    end
  end

  defp issue_format(config, _subject, "mso_mdoc", configuration, holder_jwk, %{namespaces: namespaces} = result)
       when is_map(namespaces) do
    now = System.system_time(:second)
    doc_type = Map.get(result, :doc_type) || configuration_doc_type(configuration)

    with {:ok, issuer_pem} <- mdoc_signing_pem(config),
         {:ok, x5chain} <- mdoc_signing_chain(Config.vc_signing_x5c(config)) do
      with :ok <- validate_mdoc_validity(result, now),
           true <- is_binary(doc_type) and doc_type != "" do
        Mdoc.issue(
          doc_type: doc_type,
          namespaces: namespaces,
          device_key: holder_jwk,
          issuer_pem: issuer_pem,
          x5chain: x5chain,
          validity: %{
            signed: Map.get(result, :issued_at, now),
            valid_from: Map.get(result, :valid_from, now),
            valid_until: Map.fetch!(result, :valid_until)
          }
        )
      else
        false -> {:error, :invalid_credential}
        {:error, _reason} = error -> error
      end
    else
      {:error, _reason} = error -> error
    end
  end

  defp issue_format(_config, _subject, _format, _configuration, _holder_jwk, _result), do: {:error, :invalid_credential}

  defp public_holder_jwk(holder_jwk) do
    with {:ok, alg} <- holder_algorithm(holder_jwk),
         {:ok, jwk} <- Key.verification_jwk(holder_jwk, alg: alg) do
      {_key_type, public_jwk} = JOSE.JWK.to_public_map(jwk)
      {:ok, public_jwk}
    else
      _invalid -> {:error, :invalid_holder_key}
    end
  end

  defp holder_algorithm(%{"alg" => alg}) when is_binary(alg) and alg != "", do: {:ok, alg}
  defp holder_algorithm(%{"kty" => "RSA"}), do: {:ok, "RS256"}
  defp holder_algorithm(%{"kty" => "EC", "crv" => "P-256"}), do: {:ok, "ES256"}
  defp holder_algorithm(%{"kty" => "EC", "crv" => "P-384"}), do: {:ok, "ES384"}
  defp holder_algorithm(%{"kty" => "EC", "crv" => "P-521"}), do: {:ok, "ES512"}
  defp holder_algorithm(%{"kty" => "OKP", "crv" => crv}) when crv in ["Ed25519", "Ed448"], do: {:ok, crv}
  defp holder_algorithm(_holder_jwk), do: {:error, :invalid_holder_key}

  defp validate_holder_for_format(%{"kty" => "EC", "crv" => "P-256"}, "mso_mdoc"), do: :ok
  defp validate_holder_for_format(_holder_jwk, "mso_mdoc"), do: {:error, :invalid_holder_key}
  defp validate_holder_for_format(_holder_jwk, format) when format in @sd_jwt_vc_formats, do: :ok
  defp validate_holder_for_format(_holder_jwk, "jwt_vc_json"), do: :ok
  defp validate_holder_for_format(_holder_jwk, _format), do: {:error, :unsupported_credential_format}

  defp validate_optional_numeric_dates(result) do
    if Enum.all?([:issued_at, :valid_from, :valid_until], &valid_optional_numeric_date?(result, &1)) do
      :ok
    else
      {:error, :invalid_credential}
    end
  end

  defp valid_optional_numeric_date?(result, key) do
    case Map.fetch(result, key) do
      :error -> true
      {:ok, value} -> is_integer(value) and value >= 0
    end
  end

  defp validate_mdoc_validity(result, now) do
    signed = Map.get(result, :issued_at, now)
    valid_from = Map.get(result, :valid_from, now)

    result
    |> Map.fetch(:valid_until)
    |> validate_mdoc_window(signed, valid_from)
  end

  defp validate_mdoc_window({:ok, valid_until}, signed, valid_from)
       when is_integer(signed) and signed >= 0 and is_integer(valid_from) and valid_from >= 0 and
              is_integer(valid_until) and valid_until >= 0 and signed <= valid_from and valid_from < valid_until,
       do: :ok

  defp validate_mdoc_window(_valid_until, _signed, _valid_from), do: {:error, :invalid_credential}

  defp mdoc_signing_chain(nil), do: {:ok, nil}
  defp mdoc_signing_chain([]), do: {:ok, nil}

  defp mdoc_signing_chain(chain) when is_list(chain) do
    Enum.reduce_while(chain, {:ok, []}, fn
      certificate, {:ok, certificates} when is_binary(certificate) ->
        case Base.decode64(certificate) do
          {:ok, der} when byte_size(der) > 0 -> {:cont, {:ok, [der | certificates]}}
          _other -> {:halt, {:error, :invalid_credential}}
        end

      _certificate, _acc ->
        {:halt, {:error, :invalid_credential}}
    end)
    |> case do
      {:ok, certificates} -> {:ok, Enum.reverse(certificates)}
      error -> error
    end
  end

  defp mdoc_signing_chain(_chain), do: {:error, :invalid_credential}

  defp mdoc_signing_pem(config) do
    pem = Config.vc_signing_pem(config)

    pem
    |> Key.signing_jwk()
    |> SigningAlg.infer()
    |> case do
      "ES256" -> {:ok, pem}
      _other -> {:error, :invalid_mdoc_signing_key}
    end
  rescue
    _error -> {:error, :invalid_mdoc_signing_key}
  catch
    _kind, _reason -> {:error, :invalid_mdoc_signing_key}
  end

  defp credential_configuration(config, credential_configuration_id) do
    case Config.credential_configurations_supported(config) do
      configurations when is_map(configurations) ->
        case Map.fetch(configurations, credential_configuration_id) do
          {:ok, configuration} when is_map(configuration) -> {:ok, configuration}
          _other -> {:error, :unsupported_credential_configuration}
        end

      _other ->
        {:error, :unsupported_credential_configuration}
    end
  end

  defp configuration_doc_type(configuration) do
    configuration_value(configuration, :doctype) || configuration_value(configuration, :doc_type)
  end

  defp configuration_value(configuration, key), do: MapParams.fetch(configuration, key)

  defp check_response_encryption(config, response_encryption, encrypted_request?) do
    keystore = Config.credential_encryption_keystore(config)
    required? = Config.credential_encryption_required(config)

    with :ok <- check_encryption_presence(keystore, required?, response_encryption, encrypted_request?) do
      validate_optional_response_encryption(response_encryption)
    end
  end

  defp check_encryption_presence(nil, _required?, response_encryption, _encrypted?)
       when not is_nil(response_encryption),
       do:
         {:error, :invalid_encryption_parameters,
          "This credential issuer does not support Credential Response encryption."}

  defp check_encryption_presence(_keystore, true, _response_encryption, false),
    do: {:error, :invalid_encryption_parameters, "Credential Request encryption is required by this issuer."}

  defp check_encryption_presence(_keystore, true, nil, _encrypted?),
    do: {:error, :invalid_encryption_parameters, "Credential Response encryption is required by this issuer."}

  defp check_encryption_presence(_keystore, _required?, response_encryption, false)
       when not is_nil(response_encryption),
       do:
         {:error, :invalid_encryption_parameters,
          "Credential Request encryption MUST be used when credential_response_encryption is included."}

  defp check_encryption_presence(_keystore, _required?, _response_encryption, _encrypted?), do: :ok

  defp validate_optional_response_encryption(nil), do: :ok

  defp validate_optional_response_encryption(response_encryption) do
    case CredentialEncryption.validate_response_encryption(response_encryption) do
      :ok ->
        :ok

      {:error, :invalid_encryption_parameters} ->
        {:error, :invalid_encryption_parameters, "Invalid or unsupported Credential Response encryption parameters."}
    end
  end

  defp selector({:configuration_id, id}), do: {:ok, id}

  # OID4VCI §6.2/§8.2: when the token response returned `credential_identifiers`,
  # the wallet presents one as `credential_identifier`. This issuer maps each
  # identifier 1:1 onto its `credential_configuration_id` (see the token
  # endpoint's `credential_authorization_detail/1`), so it resolves to the same
  # id; `entitled?/2` still gates it against the access token's granted set, so
  # an identifier the token was not issued for is rejected.
  defp selector({:credential_identifier, id}), do: {:ok, id}

  # A token that carries the credential entitlement claim but not this id names a
  # credential the wallet was not authorized for: a bad request (400) whose error
  # code names which selector was unknown (OID4VCI §8.3.1). A token with no
  # entitlement claim at all is not a credential-issuance token, which is the
  # genuine insufficient-scope (403) condition.
  defp entitled?(%{@credential_configuration_ids_claim => ids}, selector, id) when is_list(ids) do
    cond do
      id in ids -> :ok
      match?({:credential_identifier, _}, selector) -> {:error, :unknown_credential_identifier}
      true -> {:error, :unknown_credential_configuration}
    end
  end

  defp entitled?(_claims, _selector, _id), do: {:error, :not_entitled}

  defp verify_proofs(_config, _claims, [], _configuration_id),
    do: {:error, :invalid_proof, "A credential proof is required."}

  defp verify_proofs(config, claims, proofs, configuration_id) do
    algs = advertised_proof_algs(config, configuration_id)

    proofs
    |> Enum.reduce_while({:ok, [], []}, fn proof, {:ok, jwks, nonces} ->
      case verify_proof(config, claims, proof, algs) do
        {:ok, holder_jwk, nonce} -> {:cont, {:ok, [holder_jwk | jwks], [nonce | nonces]}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
    |> case do
      # Every proof verified against a live c_nonce. Now single-use it once for
      # the whole request (OID4VCI `proofs` share one nonce, so consuming
      # per-proof would fail the second) so a captured proof cannot be replayed.
      {:ok, holder_jwks, nonces} ->
        case consume_nonces(config, Enum.uniq(nonces)) do
          :ok -> {:ok, Enum.reverse(holder_jwks)}
          {:error, :invalid_nonce} -> invalid_nonce_error()
        end

      # OID4VCI §8.3: an invalid or expired proof nonce is `invalid_nonce`,
      # distinct from an otherwise malformed or wrongly-signed proof.
      {:error, :invalid_nonce} ->
        invalid_nonce_error()

      {:error, :invalid_proof} ->
        {:error, :invalid_proof, "Invalid credential proof."}
    end
  end

  defp invalid_nonce_error, do: {:error, :invalid_nonce, "The proof nonce is invalid or has expired."}

  # Atomically single-use the request's c_nonce(s) after the batch verifies. A
  # store that cannot `consume/1` (only `valid?/1`) must not be used for
  # issuance - fail closed rather than leave the nonce replayable.
  defp consume_nonces(config, nonces) do
    with {:ok, store} <- consuming_nonce_store(config) do
      consume_each(store, nonces)
    end
  end

  defp consuming_nonce_store(config) do
    case Callback.config_callback(config, :c_nonce_store) do
      store when is_atom(store) and not is_nil(store) ->
        if function_exported?(store, :consume, 1), do: {:ok, store}, else: {:error, :invalid_nonce}

      _store ->
        {:error, :invalid_nonce}
    end
  end

  defp consume_each(store, nonces) do
    Enum.reduce_while(nonces, :ok, fn nonce, :ok ->
      case consume_nonce!(store, nonce) do
        :ok -> {:cont, :ok}
        {:error, _reason} -> {:halt, {:error, :invalid_nonce}}
      end
    end)
  end

  defp consume_nonce!(store, nonce) do
    case store.consume(nonce) do
      :ok -> :ok
      {:error, _reason} = error -> error
      _unexpected -> raise RuntimeError, @nonce_consume_failure
    end
  rescue
    _error -> raise RuntimeError, @nonce_consume_failure
  catch
    _kind, _reason -> raise RuntimeError, @nonce_consume_failure
  end

  defp verify_proof(config, claims, {"jwt", jwt}, algs) do
    with {:ok, payload} <- peek_proof_payload(jwt),
         {:ok, nonce} <- proof_nonce(payload),
         :ok <- check_nonce(config, nonce),
         {:ok, %{jwk: holder_jwk}} <-
           CredentialProof.verify_jwt(jwt, proof_opts(config, claims, nonce, algs)) do
      {:ok, holder_jwk, nonce}
    else
      {:error, :invalid_nonce} -> {:error, :invalid_nonce}
      _other -> {:error, :invalid_proof}
    end
  end

  defp verify_proof(_config, _claims, _proof, _algs), do: {:error, :invalid_proof}

  # The configuration's advertised `proof_signing_alg_values_supported` for the
  # jwt proof type is the accepted list (OID4VCI 1.0 §12.2.4). Without one,
  # core's default applies.
  defp advertised_proof_algs(config, configuration_id) do
    with %{} = configurations <- Config.credential_configurations_supported(config),
         %{} = configuration <- Map.get(configurations, configuration_id),
         %{} = proof_types <- configuration_value(configuration, :proof_types_supported),
         %{} = jwt <- Map.get(proof_types, "jwt") || Map.get(proof_types, :jwt),
         algs when is_list(algs) <- configuration_value(jwt, :proof_signing_alg_values_supported) do
      algs
    else
      _ -> nil
    end
  end

  defp peek_proof_payload(jwt) do
    case JWS.peek_json(jwt, :payload, max_compact_bytes: @max_proof_bytes) do
      {:ok, payload} when is_map(payload) -> {:ok, payload}
      _other -> {:error, :invalid_proof}
    end
  end

  defp proof_nonce(payload) do
    case Map.get(payload, "nonce") do
      nonce when is_binary(nonce) and nonce != "" -> {:ok, nonce}
      _other -> {:error, :invalid_proof}
    end
  end

  defp check_nonce(config, nonce) do
    if nonce_valid?(config, nonce), do: :ok, else: {:error, :invalid_nonce}
  end

  defp nonce_valid?(config, nonce) do
    case Callback.config_callback(config, :c_nonce_store) do
      store when is_atom(store) and not is_nil(store) ->
        if function_exported?(store, :valid?, 1) do
          nonce_valid_from_store!(store, nonce)
        else
          false
        end

      _ ->
        false
    end
  end

  defp nonce_valid_from_store!(store, nonce) do
    case store.valid?(nonce) do
      true -> true
      false -> false
      _unexpected -> raise RuntimeError, @nonce_validity_failure
    end
  rescue
    _error -> raise RuntimeError, @nonce_validity_failure
  catch
    _kind, _reason -> raise RuntimeError, @nonce_validity_failure
  end

  defp proof_opts(config, claims, nonce, algs) do
    [issuer: config.issuer, nonce: nonce]
    |> maybe_put_client_id(claims)
    |> maybe_put_key_attestation(config)
    |> then(&if(is_list(algs), do: Keyword.put(&1, :accepted_algs, algs), else: &1))
  end

  # When the host configures trusted key-attestation keys, verify a
  # `key_attestation` header carried by the proof and (under HAIP) require one.
  defp maybe_put_key_attestation(opts, config) do
    case Config.key_attestation_trusted_jwks(config) do
      nil ->
        opts

      jwks ->
        opts
        |> Keyword.put(:key_attestation_trusted_jwks, jwks)
        |> Keyword.put(:require_key_attestation, Config.require_key_attestation?(config))
    end
  end

  # RFC 9068 §2.2 guarantees every access token JWT carries a `client_id`
  # claim, so this binds every credential-request proof's `iss` to the
  # authenticated client regardless of grant type. (Previously this only
  # fired for a `"grant_type" => "authorization_code"` claim that no token
  # minting path ever wrote, so the iss-binding check was permanently
  # dead code and a forged/absent proof `iss` was accepted.)
  defp maybe_put_client_id(opts, %{"client_id" => client_id}) when is_binary(client_id),
    do: Keyword.put(opts, :client_id, client_id)

  defp maybe_put_client_id(opts, _claims), do: opts

  defp build_credentials(config, subject, credential_configuration_id, holder_jwks) do
    case validate_configuration(config, credential_configuration_id) do
      :ok ->
        holder_jwks
        |> Enum.reduce_while(
          {:ok, []},
          &reduce_credential(&1, &2, config, subject, credential_configuration_id)
        )
        |> reverse_credentials()

      {:error, _reason} ->
        {:error, :unavailable_credential}
    end
  end

  defp reduce_credential(holder_jwk, {:ok, acc}, config, subject, credential_configuration_id) do
    case build_credential(config, subject, credential_configuration_id, holder_jwk) do
      {:ok, credential} -> {:cont, {:ok, [credential | acc]}}
      {:error, :invalid_mdoc_signing_key} -> {:halt, {:error, :invalid_mdoc_signing_key}}
      {:error, _reason} -> {:halt, {:error, :unavailable_credential}}
    end
  end

  defp reverse_credentials({:ok, credentials}), do: {:ok, Enum.reverse(credentials)}
  defp reverse_credentials(error), do: error

  defp build_credential(config, subject, credential_configuration_id, holder_jwk) do
    case invoke_build_credential!(config, subject, credential_configuration_id, holder_jwk) do
      {:ok, result} when is_map(result) ->
        issue(config, subject, credential_configuration_id, holder_jwk, result)

      other ->
        normalize_build_result(other)
    end
  end

  defp invoke_build_credential!(config, subject, credential_configuration_id, holder_jwk) do
    Config.build_credential(config, subject, credential_configuration_id, holder_jwk)
  rescue
    _error -> raise RuntimeError, @builder_failure
  catch
    _kind, _reason -> raise RuntimeError, @builder_failure
  end

  defp normalize_build_result({:error, reason}), do: {:error, reason}

  defp normalize_build_result(_other) do
    Logger.warning(@invalid_builder_result_warning)
    {:error, :invalid_credential}
  end

  defp build_deferred_credential(config, subject, transaction_id) do
    case invoke_deferred_builder(config, subject, transaction_id) do
      {:returned, result} -> validate_deferred_builder_result(result)
      :failed -> raise RuntimeError, @deferred_builder_failure
    end
  end

  defp invoke_deferred_builder(config, subject, transaction_id) do
    {:returned, Config.build_deferred_credential(config, subject, transaction_id)}
  catch
    _kind, _reason -> :failed
  end

  defp validate_deferred_builder_result(result) do
    case result do
      {:ok,
       %{
         credential_configuration_id: credential_configuration_id,
         holder_jwk: holder_jwk,
         credential: credential
       } = deferred}
      when is_binary(credential_configuration_id) and credential_configuration_id != "" and
             is_map(holder_jwk) and is_map(credential) ->
        {:ok, deferred}

      {:error, _reason} = error ->
        error

      _unexpected ->
        Logger.warning(@invalid_deferred_builder_result_warning)
        {:error, :invalid_credential}
    end
  end

  defp deferred_entitled?(%{@credential_configuration_ids_claim => ids}, credential_configuration_id)
       when is_list(ids) do
    if credential_configuration_id in ids, do: :ok, else: {:error, :not_entitled}
  end

  defp deferred_entitled?(_claims, _credential_configuration_id), do: {:error, :not_entitled}
end
