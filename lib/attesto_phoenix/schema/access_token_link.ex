defmodule AttestoPhoenix.Schema.AccessTokenLink do
  @moduledoc """
  Ecto schema linking an access token to the refresh family it was minted from
  after the authorization code was redeemed: at refresh, or by token exchange
  from a token of that family.

  Backs `AttestoPhoenix.Store.EctoCodeStore`'s implementation of
  `c:Attesto.CodeStore.record_family_access_token/3` and
  `c:Attesto.CodeStore.record_derived_access_token/3`. Revoking the family
  after authorization-code reuse stamps the redeemed code's row, and
  `c:Attesto.CodeStore.access_token_revoked?/1` reports a
  linked token revoked when its family's code row is, so a token minted after
  redemption no longer outlives containment (OAuth 2.0 Security BCP §4.13).

    * `jti` - the access token's identifier (the PRIMARY KEY).
    * `family_id` - the refresh family the token was minted from.
    * `expires_at` - the token's expiry. The sweeper deletes the row after it,
      and keeps the family's redeemed code row until then.
  """

  use Ecto.Schema

  @typedoc "A persisted access-token link."
  @type t :: %__MODULE__{
          jti: String.t() | nil,
          family_id: String.t() | nil,
          expires_at: DateTime.t() | nil,
          inserted_at: DateTime.t() | nil
        }

  @primary_key {:jti, :string, autogenerate: false}
  schema "attesto_access_token_links" do
    field :family_id, :string
    field :expires_at, :utc_datetime
    timestamps(updated_at: false, type: :utc_datetime)
  end
end
