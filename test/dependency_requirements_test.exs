defmodule AttestoPhoenix.DependencyRequirementsTest do
  use ExUnit.Case, async: false

  test "idna requires the fixed 8.x series" do
    {:idna, requirement} = dependency!(:idna)

    assert Version.match?("8.0.0", requirement)
    assert Version.match?("8.99.0", requirement)
    refute Version.match?("7.1.0", requirement)
    refute Version.match?("9.0.0", requirement)
  end

  test "plug_crypto is a direct dependency that excludes releases before 2.2.1" do
    assert {:plug_crypto, requirement} = dependency!(:plug_crypto)

    assert Version.match?("2.2.1", requirement)
    assert Version.match?("2.99.0", requirement)
    refute Version.match?("2.2.0", requirement)
    refute Version.match?("2.1.1", requirement)
    refute Version.match?("1.2.5", requirement)
    refute Version.match?("3.0.0", requirement)
  end

  test "Attesto and test-only Postgrex reject their affected predecessors" do
    case dependency!(:attesto) do
      {:attesto, requirement} when is_binary(requirement) ->
        # Phoenix 4.2 uses Attesto 2.6's durable logout-store lease contract and
        # authorization-code replay integration, 4.2.1 requires the 2.6.1
        # pre-authentication JSON bounds its token-endpoint reads rely on,
        # 4.2.2 requires 2.7.0 for its JOSE 1.11.13 floor, 4.3 requires
        # 2.8.0 for Attesto.OutboundTarget.screen/2, 4.4 requires 2.10.0
        # for Attesto.StrictJSON.decode_value/2 and Attesto.URI.valid_port?/2,
        # 4.4.1 requires 2.11.0, which refuses a present null claim where
        # an omitted one means unrestricted, 4.5 requires 2.12.0, which
        # keeps the full grant on a rotated refresh token, 4.7 requires
        # 2.13.0 for Attesto.IDToken.max_lifetime_seconds/0 and
        # Attesto.AuthorizationRequest.check_auth_time/4, and 4.8
        # requires 2.14.0, whose authorization-request validation
        # takes :request_objects_supported and whose access-token
        # verification checks the JOSE header typ. 4.12 requires 2.18.0 for
        # prompt=login freshness and serialized refresh retries, 4.15
        # requires 2.19.0 for Attesto.URI.put_query_params/3, 4.16
        # requires 2.20.0 for the pinned DPoP target URI, pairwise access
        # tokens, criteria revocation of polling grants and the shared
        # Attesto.URI origin helpers, 4.17 requires 2.21.0 for
        # Attesto.PinnedHTTP, credential encryption, status enforcement and
        # identity assertion signing, 4.18 requires 2.22.0 for the
        # per-resource metadata modules, 4.19 requires 2.23.0 for the
        # required code-store behaviour, 4.20 requires 2.24.0 for the
        # pinned HTTP entry points that take a screened target, 4.22
        # requires 2.26.0 for the replay cache's single-node start option,
        # 4.23 requires 2.27.0 for single-string authorization parameters,
        # 4.25 requires 2.30.0 for RSA and X.509 verification, 4.26
        # requires 2.31.0 for ID-JAG draft -06 claim validation, 4.27.1
        # requires 2.31.1 for the refresh client-binding order, 4.28 requires
        # 2.32.0 for shared metadata candidate ordering, and 5.0
        # requires 2.33.0 for shared FAPI-CIBA Draft 04 metadata validation and
        # registered request-signing enforcement, 5.1 requires 2.35.0 for its
        # separately configurable access-token keystore and post-quantum
        # token/DPoP verification policy, 5.2 requires 2.36.0 for the shared
        # telemetry sanitizer, 5.3 requires 2.37.0 for DPoP-only resources,
        # 5.5 requires 2.40.0 for its scope parsing policy, 5.6 requires
        # 2.41.0 for halted refusals, 6.1 requires 2.42.0 for
        # certificate-bound refresh tokens, 6.2 requires 2.43.0 for
        # access-token links and key-binding algorithm limits, and 6.3
        # requires 2.44.0 for code-store checks in introspection.
        assert Version.match?("2.44.0", requirement)
        refute Version.match?("2.43.0", requirement)
        refute Version.match?("2.42.0", requirement)
        refute Version.match?("2.41.0", requirement)
        refute Version.match?("2.40.0", requirement)
        refute Version.match?("2.39.1", requirement)
        refute Version.match?("2.37.0", requirement)
        refute Version.match?("2.36.0", requirement)
        refute Version.match?("2.35.0", requirement)
        refute Version.match?("2.34.0", requirement)
        refute Version.match?("2.33.0", requirement)
        refute Version.match?("2.32.0", requirement)
        refute Version.match?("2.31.1", requirement)
        refute Version.match?("2.31.0", requirement)
        refute Version.match?("2.30.0", requirement)
        refute Version.match?("2.29.0", requirement)
        refute Version.match?("2.27.0", requirement)
        refute Version.match?("2.26.0", requirement)
        refute Version.match?("2.25.0", requirement)
        refute Version.match?("2.24.0", requirement)
        refute Version.match?("2.23.0", requirement)
        refute Version.match?("2.22.0", requirement)
        refute Version.match?("2.21.0", requirement)
        refute Version.match?("2.20.0", requirement)
        refute Version.match?("2.19.0", requirement)
        refute Version.match?("2.18.0", requirement)
        refute Version.match?("2.17.0", requirement)
        refute Version.match?("2.16.0", requirement)
        refute Version.match?("2.15.0", requirement)
        refute Version.match?("2.14.0", requirement)
        refute Version.match?("3.0.0", requirement)
        refute Version.match?("2.13.0", requirement)
        refute Version.match?("2.12.0", requirement)
        refute Version.match?("2.11.0", requirement)
        refute Version.match?("2.10.0", requirement)
        refute Version.match?("2.9.0", requirement)
        refute Version.match?("2.8.0", requirement)
        refute Version.match?("2.7.0", requirement)
        refute Version.match?("2.6.1", requirement)
        refute Version.match?("2.6.0", requirement)
        refute Version.match?("2.5.0", requirement)
        refute Version.match?("2.4.0", requirement)
        refute Version.match?("2.3.1", requirement)
        refute Version.match?("2.2.2", requirement)
        refute Version.match?("1.15.0", requirement)

      {:attesto, opts} when is_list(opts) ->
        source_path = Keyword.fetch!(opts, :path)
        assert File.dir?(source_path)
        assert File.regular?(Path.join(source_path, "mix.exs"))

        assert File.dir?(Path.join(source_path, ".git")) or
                 File.regular?(Path.join(source_path, ".git"))
    end

    {:postgrex, requirement, _opts} = dependency!(:postgrex)
    assert Version.match?("0.23.1", requirement)
    refute Version.match?("0.23.0", requirement)
    refute Version.match?("0.22.4", requirement)
  end

  test "explicit source path selects a validated checkout" do
    source_path = Path.join(System.tmp_dir!(), "attesto-source-#{System.unique_integer([:positive])}")
    File.mkdir_p!(Path.join(source_path, ".git"))
    File.write!(Path.join(source_path, "mix.exs"), "defmodule Attesto.MixProject do\nend\n")

    on_exit(fn -> File.rm_rf!(source_path) end)

    with_environment(%{"ATTESTO_SOURCE_PATH" => source_path, "ATTESTO_PATH" => nil}, fn ->
      assert {:attesto, path: ^source_path} = dependency!(:attesto)
    end)
  end

  test "an explicit source path must be a real checkout" do
    source_path = Path.join(System.tmp_dir!(), "not-an-attesto-source-#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(source_path) end)

    with_environment(%{"ATTESTO_SOURCE_PATH" => source_path, "ATTESTO_PATH" => nil}, fn ->
      assert_raise Mix.Error, ~r/must point to a Git checkout containing mix\.exs/, fn ->
        dependency!(:attesto)
      end
    end)
  end

  test "an empty source path selects the released requirement" do
    with_environment(%{"ATTESTO_SOURCE_PATH" => "", "ATTESTO_PATH" => nil}, fn ->
      assert {:attesto, requirement} = dependency!(:attesto)
      assert Version.match?("2.44.0", requirement)
      refute Version.match?("2.43.0", requirement)
      refute Version.match?("2.42.0", requirement)
      refute Version.match?("2.40.0", requirement)
      refute Version.match?("2.39.1", requirement)
      refute Version.match?("2.37.0", requirement)
      refute Version.match?("2.36.0", requirement)
      refute Version.match?("2.35.0", requirement)
      refute Version.match?("2.34.0", requirement)
      refute Version.match?("2.33.0", requirement)
      refute Version.match?("2.32.0", requirement)
      refute Version.match?("2.31.1", requirement)
      refute Version.match?("2.31.0", requirement)
      refute Version.match?("2.30.0", requirement)
      refute Version.match?("2.29.0", requirement)
      refute Version.match?("2.27.0", requirement)
      refute Version.match?("2.26.0", requirement)
      refute Version.match?("2.20.0", requirement)
      refute Version.match?("2.19.0", requirement)
      refute Version.match?("2.18.0", requirement)
      refute Version.match?("2.17.0", requirement)
      refute Version.match?("2.16.0", requirement)
      refute Version.match?("2.15.0", requirement)
      refute Version.match?("2.14.0", requirement)
      refute Version.match?("3.0.0", requirement)
      refute Version.match?("2.13.0", requirement)
      refute Version.match?("2.12.0", requirement)
      refute Version.match?("2.11.0", requirement)
      refute Version.match?("2.10.0", requirement)
      refute Version.match?("2.9.0", requirement)
      refute Version.match?("2.8.0", requirement)
      refute Version.match?("2.7.0", requirement)
      refute Version.match?("2.6.1", requirement)
      refute Version.match?("2.6.0", requirement)
      refute Version.match?("2.5.0", requirement)
      refute Version.match?("2.4.0", requirement)
      refute Version.match?("2.3.1", requirement)
      refute Version.match?("2.2.2", requirement)
      refute Version.match?("1.15.0", requirement)
    end)
  end

  test "Hex package metadata ignores inherited source opt-ins" do
    output_path =
      Path.join(System.tmp_dir!(), "attesto-phoenix-hex-guard-#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(output_path) end)

    {output, exit_code} =
      System.cmd(
        System.find_executable("mix"),
        ["hex.build", "--unpack", "--output", output_path],
        env: [
          {"MIX_ENV", "dev"},
          {"ATTESTO_PATH", "1"},
          {"ATTESTO_SOURCE_PATH", "/missing/attesto-source"}
        ],
        stderr_to_stdout: true
      )

    assert exit_code == 0, output

    metadata = File.read!(Path.join(output_path, "hex_metadata.config"))
    assert metadata =~ ~s(<<"version">>,<<"#{Mix.Project.config()[:version]}">>)
    assert metadata =~ ~s(<<"name">>,<<"attesto">>)
    assert metadata =~ ~s(<<"requirement">>,<<">= 2.44.0 and < 3.0.0">>)
    assert File.regular?(Path.join(output_path, "guides/upgrade_6_0.md"))
    assert File.regular?(Path.join(output_path, "guides/upgrade_5_0.md"))
    assert File.regular?(Path.join(output_path, "guides/upgrade_4_0.md"))
  end

  defp with_environment(values, fun) do
    previous = Map.new(values, fn {key, _value} -> {key, System.get_env(key)} end)

    Enum.each(values, fn
      {key, nil} -> System.delete_env(key)
      {key, value} -> System.put_env(key, value)
    end)

    try do
      fun.()
    after
      Enum.each(previous, fn
        {key, nil} -> System.delete_env(key)
        {key, value} -> System.put_env(key, value)
      end)
    end
  end

  defp dependency!(app) do
    AttestoPhoenix.MixProject.project()
    |> Keyword.fetch!(:deps)
    |> Enum.find(&(elem(&1, 0) == app))
  end
end
