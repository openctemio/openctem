-- When a package list was made, beside when it was imported. An old list
-- imported today says nothing about today: it must not overwrite a newer one,
-- and it does not prove that a package is gone.
-- Design: docs/specs/package-list-times.md
--
-- Live impact: one nullable column without a default (no rewrite, a short
-- exclusive lock on asset_software) and one new empty table. Rows from before
-- have no time: their lists stated one that was never read.
SET LOCAL lock_timeout = '2s';

ALTER TABLE asset_software ADD COLUMN observed_at timestamptz;
COMMENT ON COLUMN asset_software.observed_at IS
    'The time stated by the newest source that listed this software here. NULL: the last list that named it stated none, or the row is older than this column.';

CREATE TABLE asset_package_lists (
    tenant_id            uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    asset_id             uuid        NOT NULL,
    channel              text        NOT NULL,
    location             text        NOT NULL DEFAULT '',
    observed_at          timestamptz,
    complete_observed_at timestamptz,
    imported_at          timestamptz NOT NULL DEFAULT now(),
    packages             integer     NOT NULL DEFAULT 0,
    CONSTRAINT pk_asset_package_lists PRIMARY KEY (tenant_id, asset_id, channel, location),
    CONSTRAINT fk_asset_package_lists_asset FOREIGN KEY (tenant_id, asset_id)
        REFERENCES assets (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_asset_package_lists_observed CHECK (observed_at IS NULL OR observed_at <= imported_at),
    CONSTRAINT chk_asset_package_lists_complete CHECK (complete_observed_at IS NULL
        OR (observed_at IS NOT NULL AND complete_observed_at <= observed_at)),
    CONSTRAINT chk_asset_package_lists_packages CHECK (packages >= 0)
);
COMMENT ON TABLE asset_package_lists IS
    'The package lists an asset has received, one row per source (channel) and file (location).';
COMMENT ON COLUMN asset_package_lists.observed_at IS
    'Newest time stated by a list of this source and file. An older list changes nothing.';
COMMENT ON COLUMN asset_package_lists.complete_observed_at IS
    'Newest time stated by a list known to name every package of the file. Only this proves that a package is gone; NULL is no proof. Withdrawn when a list that is not such a proof removes a package from the file.';
COMMENT ON COLUMN asset_package_lists.imported_at IS
    'When the last list that was applied arrived.';
