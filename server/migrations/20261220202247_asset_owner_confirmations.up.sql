-- Owner confirmation (docs/architecture/owner-confirmation.md).
--
-- asset_owner_confirmations: one row per key asset whose owners were asked
-- to confirm they still own it (sparse: an asset never asked has no row).
-- 'due' = waiting for an answer, 'confirmed' = an owner said it is theirs,
-- 'disputed' = an owner said it is not theirs (the owners stay until an
-- administrator changes them). Written by the daily owner-confirmation job
-- and by the answer endpoints; read by the asset list's owner_confirmation
-- filter. Holds no asset data, only the state and who answered.
--
-- asset_owner_confirmation_runs: per tenant, when the daily job last ran, so
-- a tenant is asked at most once a day.
--
-- Live impact: two new empty tables; nothing on existing tables is locked or
-- rewritten. The job fills them after deploy.

CREATE TABLE asset_owner_confirmations (
    tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    asset_id     uuid NOT NULL,
    state        text NOT NULL,
    requested_at timestamptz,
    confirmed_at timestamptz,
    answered_at  timestamptz,
    answered_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    answer_note  text,
    reminded_at  timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id),
    CONSTRAINT fk_asset_owner_confirmations_tenant_asset FOREIGN KEY (tenant_id, asset_id)
        REFERENCES assets(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_asset_owner_confirmations_state CHECK (state IN ('due', 'confirmed', 'disputed')),
    CONSTRAINT chk_asset_owner_confirmations_note CHECK (char_length(answer_note) <= 500)
);

CREATE INDEX idx_asset_owner_confirmations_state ON asset_owner_confirmations (tenant_id, state);

COMMENT ON TABLE asset_owner_confirmations IS
    'Owner confirmation: key assets whose owners were asked to confirm ownership (sparse), written by the daily job and the answer endpoints.';

CREATE TABLE asset_owner_confirmation_runs (
    tenant_id   uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    last_run_at timestamptz NOT NULL
);

COMMENT ON TABLE asset_owner_confirmation_runs IS
    'Owner confirmation: when the daily job last ran for a tenant.';
