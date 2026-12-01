defmodule AttestoPhoenix.ConsentGrantTest do
  @moduledoc """
  Pure (no-DB) tests for the consent binding and its canonical hash
  (RFC 6749 §4.1.1): the binding built from an `%Attesto.AuthorizationRequest{}`,
  order-agnostic scope-set hashing (RFC 6749 §3.3), and a hash that changes when
  the client, redirect URI, scope set, subject, authorization details, PKCE
  challenge, or PKCE method differs.
  """

  use ExUnit.Case, async: true

  alias AttestoPhoenix.ConsentGrant

  @subject "sub-123"

  defp request(overrides \\ []) do
    base = %Attesto.AuthorizationRequest{
      response_type: "code",
      client_id: "client-1",
      redirect_uri: "https://rp.example/cb",
      scope: ["openid", "profile"],
      code_challenge: "challenge-xyz",
      code_challenge_method: "S256"
    }

    struct!(base, overrides)
  end

  defp params(overrides \\ %{}) do
    Map.merge(
      %{
        "response_type" => "code",
        "client_id" => "client-1",
        "redirect_uri" => "https://rp.example/cb",
        "scope" => "openid profile",
        "code_challenge" => "challenge-xyz",
        "code_challenge_method" => "S256"
      },
      overrides
    )
  end

  describe "binding/2" do
    test "maps the request fields and subject into the binding" do
      assert ConsentGrant.binding(request(), @subject) == %{
               subject: @subject,
               client_id: "client-1",
               redirect_uri: "https://rp.example/cb",
               scope: ["openid", "profile"],
               resource: [],
               claims: %{},
               authorization_details: [],
               dpop_jkt: nil,
               code_challenge: "challenge-xyz",
               code_challenge_method: "S256"
             }
    end

    test "carries absent PKCE fields through unchanged" do
      binding = ConsentGrant.binding(request(code_challenge: nil, code_challenge_method: nil), @subject)
      assert binding.code_challenge == nil
      assert binding.code_challenge_method == nil
    end

    test "wraps a nil scope into an empty list" do
      binding = ConsentGrant.binding(request(scope: nil), @subject)
      assert binding.scope == []
    end
  end

  describe "binding_from_params/2" do
    test "maps raw string-keyed params into the same binding as a validated request" do
      assert ConsentGrant.binding_from_params(params(), @subject) ==
               ConsentGrant.binding(request(), @subject)
    end

    test "hashes byte-identically to binding/2 for the equivalent request" do
      from_params = ConsentGrant.binding_from_params(params(), @subject)
      from_request = ConsentGrant.binding(request(), @subject)

      assert ConsentGrant.binding_hash(from_params) == ConsentGrant.binding_hash(from_request)
    end

    test "the :scope option binds the scope the policy decided, not the raw parameter" do
      # A request that omitted scope (or a pushed one without it) reaches
      # :consent with the policy's default in request.scope.
      defaulted = request(scope: ["profile"])
      raw = Map.delete(params(), "scope")

      refute ConsentGrant.binding_hash(ConsentGrant.binding_from_params(raw, @subject)) ==
               ConsentGrant.binding_hash(ConsentGrant.binding(defaulted, @subject))

      for scope <- [["profile"], "profile"] do
        assert ConsentGrant.binding_hash(ConsentGrant.binding_from_params(raw, @subject, scope: scope)) ==
                 ConsentGrant.binding_hash(ConsentGrant.binding(defaulted, @subject))
      end

      # A policy that narrowed the request: the option replaces the raw scope.
      narrowed = request(scope: ["openid"])

      assert ConsentGrant.binding_hash(ConsentGrant.binding_from_params(params(), @subject, scope: narrowed.scope)) ==
               ConsentGrant.binding_hash(ConsentGrant.binding(narrowed, @subject))
    end

    test "the :resource option binds the resource the request was bound to, not the raw parameter" do
      # A request naming no resource reaches :consent with the host's
      # resource_indicators :default_resources_for choice in request.resource.
      resource = "https://api.example/mcp/reports"
      defaulted = request(resource: [resource])

      refute ConsentGrant.binding_hash(ConsentGrant.binding_from_params(params(), @subject)) ==
               ConsentGrant.binding_hash(ConsentGrant.binding(defaulted, @subject))

      for option <- [[resource], resource] do
        assert ConsentGrant.binding_hash(
                 ConsentGrant.binding_from_params(params(), @subject, scope: defaulted.scope, resource: option)
               ) == ConsentGrant.binding_hash(ConsentGrant.binding(defaulted, @subject))
      end
    end

    test "a malformed :resource option is refused" do
      for resource <- ["", [""], [:api], 42, %{}] do
        assert {:error, :invalid_binding} =
                 ConsentGrant.safe_binding_from_params(params(), @subject, resource: resource)
      end
    end

    test "a malformed :scope option is refused" do
      for scope <- [[""], ["two words"], [:openid], 42, %{}] do
        assert {:error, :invalid_binding} = ConsentGrant.safe_binding_from_params(params(), @subject, scope: scope)
      end
    end

    test "scope order remains insignificant across raw params and validated request" do
      from_params = ConsentGrant.binding_from_params(params(%{"scope" => "email openid profile"}), @subject)
      from_request = ConsentGrant.binding(request(scope: ["openid", "profile", "email"]), @subject)

      assert ConsentGrant.binding_hash(from_params) == ConsentGrant.binding_hash(from_request)
    end

    test "absent PKCE params hash identically through both builders" do
      from_params =
        params(%{})
        |> Map.drop(["code_challenge", "code_challenge_method"])
        |> ConsentGrant.binding_from_params(@subject)

      from_request = ConsentGrant.binding(request(code_challenge: nil, code_challenge_method: nil), @subject)

      assert from_params.code_challenge == nil
      assert from_params.code_challenge_method == nil
      assert ConsentGrant.binding_hash(from_params) == ConsentGrant.binding_hash(from_request)
    end

    test "missing scope becomes the same empty list as a nil request scope" do
      from_params =
        params(%{})
        |> Map.delete("scope")
        |> ConsentGrant.binding_from_params(@subject)

      from_request = ConsentGrant.binding(request(scope: nil), @subject)

      assert from_params.scope == []
      assert ConsentGrant.binding_hash(from_params) == ConsentGrant.binding_hash(from_request)
    end

    test "unknown params do not affect the canonical hash" do
      base = ConsentGrant.binding_from_params(params(), @subject)
      extra = ConsentGrant.binding_from_params(params(%{"future_param" => "ignored"}), @subject)

      assert ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(extra)
    end

    test "resource, claims, and dpop_jkt match the equivalent validated request" do
      dpop_jkt = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)

      raw =
        params(%{
          "resource" => ["https://b.example", "https://a.example", "https://a.example"],
          "claims" => ~s({"userinfo":{"email":{"essential":true}}}),
          "dpop_jkt" => dpop_jkt
        })

      request =
        request(
          resource: ["https://a.example", "https://b.example"],
          claims: %{"userinfo" => %{"email" => %{"essential" => true}}},
          dpop_jkt: dpop_jkt
        )

      assert {:ok, from_params} = ConsentGrant.safe_binding_from_params(raw, @subject)
      from_request = ConsentGrant.binding(request, @subject)

      assert from_params == from_request
      assert ConsentGrant.binding_hash(from_params) == ConsentGrant.binding_hash(from_request)
    end

    test "authorization_details match the equivalent validated request" do
      details = [
        %{"type" => "openid_credential", "credential_configuration_id" => "UniversityDegree"},
        %{"type" => "payment_initiation", "instructedAmount" => %{"currency" => "EUR", "amount" => "1"}}
      ]

      raw = params(%{"authorization_details" => JSON.encode!(details)})

      assert {:ok, from_params} = ConsentGrant.safe_binding_from_params(raw, @subject)
      from_request = ConsentGrant.binding(request(authorization_details: details), @subject)

      assert from_params == from_request
      assert ConsentGrant.binding_hash(from_params) == ConsentGrant.binding_hash(from_request)
    end

    test "malformed raw values return a controlled error" do
      invalid = [
        %{"client_id" => %{}},
        %{"redirect_uri" => []},
        %{"scope" => %{}},
        %{"resource" => ["https://a.example", 1]},
        %{"claims" => "[]"},
        %{"claims" => %{"userinfo" => {:not, :json}}},
        %{"authorization_details" => "{}"},
        %{"authorization_details" => ~s(["openid_credential"])},
        %{"authorization_details" => [%{"type" => {:not, :json}}]},
        %{"authorization_details" => %{"type" => "openid_credential"}},
        %{"dpop_jkt" => %{}},
        %{"code_challenge" => []}
      ]

      for override <- invalid do
        raw = params(override)
        assert {:error, :invalid_binding} = ConsentGrant.safe_binding_from_params(raw, @subject)

        assert_raise ArgumentError, "invalid consent binding parameters", fn ->
          ConsentGrant.binding_from_params(raw, @subject)
        end
      end
    end
  end

  describe "binding_hash/1" do
    test "is a stable, url-safe, unpadded base64 string" do
      hash = ConsentGrant.binding_hash(ConsentGrant.binding(request(), @subject))

      assert is_binary(hash)
      assert hash == ConsentGrant.binding_hash(ConsentGrant.binding(request(), @subject))
      # url-base64 alphabet, no padding.
      assert hash =~ ~r/\A[A-Za-z0-9_-]+\z/
    end

    test "scope order is NOT significant (RFC 6749 §3.3): a reordered scope set hashes identically" do
      forward = ConsentGrant.binding(request(scope: ["openid", "profile", "email"]), @subject)
      reordered = ConsentGrant.binding(request(scope: ["email", "openid", "profile"]), @subject)

      assert ConsentGrant.binding_hash(forward) == ConsentGrant.binding_hash(reordered)
    end

    test "resource order and duplicate entries are insignificant" do
      forward = ConsentGrant.binding(request(resource: ["https://a.example", "https://b.example"]), @subject)

      reordered =
        ConsentGrant.binding(
          request(resource: ["https://b.example", "https://a.example", "https://a.example"]),
          @subject
        )

      assert ConsentGrant.binding_hash(forward) == ConsentGrant.binding_hash(reordered)
    end

    test "claims object key order is insignificant at every nesting level" do
      left =
        ConsentGrant.binding(
          request(claims: %{"userinfo" => %{"name" => nil, "email" => %{"essential" => true}}}),
          @subject
        )

      right =
        ConsentGrant.binding(
          request(claims: %{"userinfo" => %{"email" => %{"essential" => true}, "name" => nil}}),
          @subject
        )

      assert ConsentGrant.binding_hash(left) == ConsentGrant.binding_hash(right)
    end

    test "length framing prevents cross-field delimiter collisions" do
      left = ConsentGrant.binding(request(client_id: "client\nredirect"), "subject")
      right = ConsentGrant.binding(request(client_id: "redirect"), "subject\nclient")

      refute ConsentGrant.binding_hash(left) == ConsentGrant.binding_hash(right)
    end

    test "a space-joined scope string and the parsed scope list hash identically" do
      from_list = ConsentGrant.binding(request(scope: ["openid", "profile"]), @subject)
      # The consent screen may carry the requested scope as a parsed list while a
      # raw request carries the string set; both must hash the same.
      from_string_set = %{from_list | scope: ["profile", "openid"]}

      assert ConsentGrant.binding_hash(from_list) == ConsentGrant.binding_hash(from_string_set)
    end

    test "a different scope SET changes the hash" do
      base = ConsentGrant.binding(request(scope: ["openid", "profile"]), @subject)
      widened = ConsentGrant.binding(request(scope: ["openid", "profile", "email"]), @subject)

      refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(widened)
    end

    test "a different client_id changes the hash" do
      base = ConsentGrant.binding(request(), @subject)
      other = ConsentGrant.binding(request(client_id: "client-2"), @subject)

      refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(other)
    end

    test "a different redirect_uri changes the hash" do
      base = ConsentGrant.binding(request(), @subject)
      other = ConsentGrant.binding(request(redirect_uri: "https://evil.example/cb"), @subject)

      refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(other)
    end

    test "a different subject changes the hash" do
      base = ConsentGrant.binding(request(), @subject)
      other = ConsentGrant.binding(request(), "sub-456")

      refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(other)
    end

    test "a different code_challenge changes the hash" do
      base = ConsentGrant.binding(request(), @subject)
      other = ConsentGrant.binding(request(code_challenge: "challenge-other"), @subject)

      refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(other)
    end

    test "a different code_challenge_method changes the hash" do
      base = ConsentGrant.binding(request(code_challenge_method: "S256"), @subject)
      other = ConsentGrant.binding(request(code_challenge_method: "plain"), @subject)

      refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(other)
    end

    test "different resource, claims, or dpop_jkt values change the hash" do
      base = ConsentGrant.binding(request(), @subject)

      changed = [
        ConsentGrant.binding(request(resource: ["https://resource.example"]), @subject),
        ConsentGrant.binding(request(claims: %{"userinfo" => %{"email" => nil}}), @subject),
        ConsentGrant.binding(request(dpop_jkt: "thumbprint"), @subject)
      ]

      for binding <- changed do
        refute ConsentGrant.binding_hash(base) == ConsentGrant.binding_hash(binding)
      end
    end

    test "authorization_details change the hash" do
      degree = %{"type" => "openid_credential", "credential_configuration_id" => "UniversityDegree"}
      payment = %{"type" => "payment_initiation", "instructedAmount" => %{"currency" => "EUR"}}

      base = ConsentGrant.binding(request(), @subject)

      changed = [
        ConsentGrant.binding(request(authorization_details: [degree]), @subject),
        ConsentGrant.binding(request(authorization_details: [degree, payment]), @subject),
        ConsentGrant.binding(request(authorization_details: [payment, degree]), @subject)
      ]

      hashes = Enum.map([base | changed], &ConsentGrant.binding_hash/1)

      assert length(Enum.uniq(hashes)) == length(hashes)
    end

    test "authorization_details object key order is insignificant" do
      left =
        ConsentGrant.binding(
          request(authorization_details: [%{"type" => "openid_credential", "credential_configuration_id" => "A"}]),
          @subject
        )

      right =
        ConsentGrant.binding(
          request(authorization_details: [%{"credential_configuration_id" => "A", "type" => "openid_credential"}]),
          @subject
        )

      assert ConsentGrant.binding_hash(left) == ConsentGrant.binding_hash(right)
    end

    test "a binding without authorization_details hashes as one that omits the key" do
      binding = ConsentGrant.binding(request(), @subject)

      assert ConsentGrant.binding_hash(binding) ==
               ConsentGrant.binding_hash(Map.delete(binding, :authorization_details))

      assert ConsentGrant.binding_hash(binding) == "eUoIAUahrPmq9RcTg-_uqVjShv9CwoqTH-mC-D_Y1eo"
    end

    test "an absent code_challenge hashes as the empty string, distinct from any present one" do
      absent = ConsentGrant.binding(request(code_challenge: nil), @subject)
      empty = ConsentGrant.binding(request(code_challenge: ""), @subject)
      present = ConsentGrant.binding(request(code_challenge: "x"), @subject)

      refute ConsentGrant.binding_hash(absent) == ConsentGrant.binding_hash(empty)
      refute ConsentGrant.binding_hash(absent) == ConsentGrant.binding_hash(present)
    end

    test "an absent code_challenge_method hashes as the empty string, distinct from any present one" do
      absent = ConsentGrant.binding(request(code_challenge_method: nil), @subject)
      empty = ConsentGrant.binding(request(code_challenge_method: ""), @subject)
      present = ConsentGrant.binding(request(code_challenge_method: "S256"), @subject)

      refute ConsentGrant.binding_hash(absent) == ConsentGrant.binding_hash(empty)
      refute ConsentGrant.binding_hash(absent) == ConsentGrant.binding_hash(present)
    end
  end
end
