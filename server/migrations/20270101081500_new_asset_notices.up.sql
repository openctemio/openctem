-- =============================================================================
-- Migration: new-asset notices follow what each reader may see
-- Description: notification_assets keeps the assets an asset notice stands
-- for, so its text is decided per reader. new_asset_windows and
-- new_asset_pending keep the coalescing window of the new-asset notices, so it
-- survives a restart and several API copies send one notice.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS notification_assets (
    notification_id uuid    NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    asset_id        uuid    NOT NULL,
    tenant_id       uuid    NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    position        integer NOT NULL,
    became_exposed  boolean NOT NULL DEFAULT false,
    to_review       boolean NOT NULL DEFAULT false,
    edge_provider   text    NOT NULL DEFAULT '',
    PRIMARY KEY (notification_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_notification_assets_tenant ON notification_assets (tenant_id, notification_id);

CREATE TABLE IF NOT EXISTS new_asset_windows (
    tenant_id uuid        NOT NULL PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    closes_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS new_asset_pending (
    tenant_id      uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    asset_id       uuid        NOT NULL,
    became_exposed boolean     NOT NULL DEFAULT false,
    run_id         uuid,
    edge_provider  text        NOT NULL DEFAULT '',
    queued_at      timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_new_asset_pending_queued ON new_asset_pending (queued_at);

-- Policies in shadow mode, like the other tenant tables (row security stays off).
CREATE POLICY notification_assets_tenant_isolation ON notification_assets
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
CREATE POLICY new_asset_windows_tenant_isolation ON new_asset_windows
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
CREATE POLICY new_asset_pending_tenant_isolation ON new_asset_pending
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
