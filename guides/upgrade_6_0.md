# Upgrading to AttestoPhoenix 6.0

AttestoPhoenix 6.0 changes two defaults that let a client act without anyone
having approved it, and requires the callback that hides which clients exist. No
database migration is required. Every change can be made in your host while it
still runs 5.x, so deploy them first and upgrade after.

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

## Add the dummy secret check

In 6.0, `AttestoPhoenix.Config` raises at boot when `client_secret_basic` or
`client_secret_post` is supported and no `:verify_dummy_client_secret` callback
resolves. Both are supported by default. The server calls it for a client that
does not exist, so that the refusal takes as long as a wrong secret does.
Implement `c:AttestoPhoenix.ClientStore.verify_dummy_client_secret/1` with the
same password hash your `verify_client_secret/2` uses:

```elixir
@impl true
def verify_dummy_client_secret(_secret), do: Bcrypt.no_user_verify()
```

or with a flat callback:

```elixir
verify_dummy_client_secret: &MyApp.OAuth.verify_dummy_client_secret/1
```

If your `verify_client_secret/2` compares a fast digest, do that same comparison
against a fixed value. Then delete any `verify_client_secret(:unknown_client, _)`
clause; 6.0 never calls it.

## Replace removed functions

| Removed | Use |
| --- | --- |
| `AttestoPhoenix.Config.schema_prefix/0,1` | `AttestoPhoenix.Config.table_prefix/0,1` |
| `AttestoPhoenix.Callback.to_fun1/1` | a closure around `AttestoPhoenix.Callback.invoke/2` |
| `AttestoPhoenix.Schema.DeviceCode.to_pending_view/1` | `c:Attesto.DeviceCodeStore.lookup_user_code/1` on the store |
| `AttestoPhoenix.VerifierEncryption` | none; nothing in the library used it |

The `:schema_prefix` configuration option is unchanged.
