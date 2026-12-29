# Resource indicators (RFC 8707)

When one authorization server fronts more than one protected resource (say an
admin API and an end-user API, or several MCP endpoints), a single fixed `aud`
cannot separate a token meant for one from a token meant for another — only
scope would, and scope is application policy, not a cryptographic boundary.
RFC 8707 fixes that: a client names the resource it wants with a `resource`
parameter, and the AS mints the token's `aud` to that identifier, so a token
issued for resource A is structurally invalid at sibling resource B.

It works across every grant. A client sends `resource` on the authorization
request (bound to the code) or the token request (`client_credentials`, token
exchange, jwt-bearer); the token endpoint mints `aud` from it, refresh carries
and may narrow it (subset-only), and token exchange cannot widen `aud` beyond
the subject token's or outlive it. Exchanged access tokens identify the
authenticated exchanging client and carry an RFC 8693 `act` delegation chain.
One or more resources are allowed (a multi-resource grant
mints a JWT `aud` array). A requested resource the server does not serve is
rejected with `invalid_target`.

`resource_indicators[:allowed_resources]` lists the resource identifiers this
server is willing to mint for (besides its own `:audience`, always served);
`:allowed_resources_for` is an optional `(client -> [uri])` callback for
per-client scoping. With neither set and no `resource` requested, issuance keeps
the single configured `:audience` — so single-resource deployments need no
change.

## Clients that send no `resource`

Some clients never send `resource`, so their tokens carry `:audience` and a
resource server that requires its own identifier in `aud` rejects them.
`:default_resources_for` is an optional
`(client, scope -> [uri])` callback that chooses the resources for a
request naming none. It runs at the authorization endpoint (direct, pushed, and
resumed requests), device authorization, and CIBA, and receives the effective
scope after the `:authorize_scope` default for an omitted scope. Its result is
checked exactly like a requested `resource`, so it cannot widen what a client
may target, and `[]` keeps the `:audience` default:

```elixir
def default_resources(_client, scope) do
  # One MCP endpoint per scope family; ambiguous scope keeps the default audience.
  case scope |> Enum.map(&MyApp.MCP.endpoint_for_scope/1) |> Enum.reject(&is_nil/1) |> Enum.uniq() do
    [uri] -> [uri]
    _none_or_several -> []
  end
end
```

## Scope policy can see resources

`:authorize_scope` and `:authorize_subject_scope` receive the requested
resources, so a host can refuse a combination with `invalid_target`. See
[Configuration](configuration.md#scope-and-subject-policy).

## Protected-resource metadata

This is the issuer half of the RFC 9728 ↔ RFC 8707 chain: a resource
advertises its identifier via protected-resource metadata, the client echoes it
as `resource`, the AS mints that `aud`, and the resource server validates it.
See [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) for the
complete MCP integration or [`attesto_mcp`](https://hex.pm/packages/attesto_mcp)
for only the lower-level resource boundary.
[Protecting resources](protecting_resources.md#protected-resource-metadata)
covers the RFC 9728 documents and the `resource_metadata` challenge pointer.
