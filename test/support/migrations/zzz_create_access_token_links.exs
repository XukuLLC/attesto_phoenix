defmodule AttestoPhoenix.TestRepo.Migrations.CreateAccessTokenLinks do
  @moduledoc """
  Test-suite migration for the access-token link table: access tokens minted
  after an authorization code was redeemed, linked to their refresh family so
  code-reuse containment revokes them. Mirrors the table the migration task
  generates.
  """

  use Ecto.Migration

  def change do
    create table(:attesto_access_token_links, primary_key: false) do
      add(:jti, :string, size: 255, primary_key: true, null: false)
      add(:family_id, :string, size: 255, null: false)
      add(:expires_at, :utc_datetime, null: false)

      timestamps(updated_at: false, type: :utc_datetime)
    end

    create(index(:attesto_access_token_links, [:family_id]))
    create(index(:attesto_access_token_links, [:expires_at]))
  end
end
