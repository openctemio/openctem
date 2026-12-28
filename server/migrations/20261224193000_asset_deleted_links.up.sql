-- What a deleted asset was linked to, kept until the asset is purged (30
-- days), so that restoring it gives back its relationships, groups, owners,
-- services and the rest instead of an empty shell. One row per detached row, as
-- it was. docs/architecture/asset-deletion.md.
--
-- Live impact: one new empty table. Assets deleted before this have no rows
-- here: their links were not kept, and they cannot be restored.
CREATE TABLE IF NOT EXISTS asset_deleted_links (
    id         uuid        NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id  uuid        NOT NULL,
    asset_id   uuid        NOT NULL,
    kind       varchar(64) NOT NULL,
    row_data   jsonb       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_asset_deleted_links PRIMARY KEY (id),
    CONSTRAINT fk_asset_deleted_links_asset FOREIGN KEY (tenant_id, asset_id)
        REFERENCES assets (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_asset_deleted_links_row CHECK (jsonb_typeof(row_data) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_asset_deleted_links_asset ON asset_deleted_links (tenant_id, asset_id);

COMMENT ON TABLE asset_deleted_links IS
    'Rows a soft-deleted asset was detached from (relationships, groups, owners, services, ...), as they were, until the asset is restored or purged. Nothing but the restore reads it.';
COMMENT ON COLUMN asset_deleted_links.kind IS
    'The table the row comes from; "asset" holds the original name and "child" an asset whose parent it was.';
