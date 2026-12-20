-- A merged asset keeps its id as an alias of the asset it was folded into, with
-- a record of everything it held, so links and bookmarks to the old id still
-- open the surviving asset and nothing the merged asset knew is lost.
-- Additive: a new table; no existing row changes.
CREATE TABLE asset_aliases (
    tenant_id    UUID        NOT NULL,
    alias_id     UUID        NOT NULL,
    asset_id     UUID        NOT NULL,
    alias_name   VARCHAR(1024) NOT NULL DEFAULT '',
    merged_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The merged asset's whole row as it was before the merge.
    snapshot     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- Values the merge could not both keep on the one row (the other side's
    -- description, a property with two values, ...), kept side by side.
    conflicts    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT pk_asset_aliases PRIMARY KEY (tenant_id, alias_id),
    CONSTRAINT fk_asset_aliases_asset FOREIGN KEY (tenant_id, asset_id)
        REFERENCES assets(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_asset_aliases_asset ON asset_aliases (tenant_id, asset_id);
COMMENT ON TABLE asset_aliases IS
    'Ids of assets merged into another asset: alias_id now resolves to asset_id. snapshot holds the merged row, conflicts the values the one row could not hold together.';
