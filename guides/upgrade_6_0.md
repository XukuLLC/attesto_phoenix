# Upgrading to AttestoPhoenix 6.0

AttestoPhoenix 6.0 changes two defaults that let a client act without anyone
having approved it. No database migration is required. Both changes can be made
in your host while it still runs 5.x, so deploy them first and upgrade after.

## Return each client's grant types

Before 6.0, a client could use every grant the server supports unless the host
configured `:client_grant_types`. In 6.0, when that callback is unset or returns
`nil`, the token endpoint refuses these grants with `unsupported_grant_type`:

  * `client_credentials`
  * `urn:ietf:params:oauth:grant-type:token-exchange`
  * `urn:ietf:params:oauth:grant-type:jwt-bearer`

No resource owner approves those requests. The other supported grants still
work without a list. Client ID Metadata Document clients are unaffected: their
document's `grant_types` already applies.

Return the registered list from your client store:

```elixir
@impl true
def client_grant_types(client), do: client.grant_types
```

or with a flat callback:

```elixir
client_grant_types: &MyApp.OAuth.client_grant_types/1
```

A returned list is exact, so it must name every grant the client uses, including
`refresh_token`. Before you upgrade, find the clients that use the three grants
above and confirm that their lists name them. After you upgrade, refusals for a
missing list carry the telemetry reason `:client_grant_types_not_configured` on
`[:attesto_phoenix, :token, :stop]`.

If you accept dynamic registrations, persist the `grant_types` value handed to
`:register_client` and return it here.

## Configure consent when registration is enabled

Without a `:consent` callback, the authorization endpoint grants consent
implicitly to a confidential client, on the basis that the operator provisioned
it. A client that registers itself can choose to be confidential, so it received
an authorization code for a signed-in user with no approval.

In 6.0, `AttestoPhoenix.Config` raises at boot when `registration_enabled: true`
and `authorization_code` is supported but no `:consent` callback resolves.
Implement `c:AttestoPhoenix.ConsentPolicy.consent/3`:

```elixir
consent_policy: MyApp.OAuth.ConsentPolicy
```

The callback runs for every client, including ones you provisioned. To keep
skipping the prompt for those, return `{:consented, subject}` for clients your
own records mark as provisioned by you. Do not base that on whether the client
is confidential.

Hosts that do not enable registration are unaffected.
