-- When an organization's last out-of-scope change was asked for, and when the
-- background pass that applies it last finished, so a page can say that a
-- change is still being applied. One small row per organization; nothing to
-- backfill. Design: docs/architecture/out-of-scope.md.
CREATE TABLE IF NOT EXISTS scope_effect_state (
    tenant_id    uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    requested_at timestamptz,
    applied_at   timestamptz,
    failed_at    timestamptz
);
COMMENT ON TABLE scope_effect_state IS
    'Out-of-scope changes per organization: requested_at = last change asked for; applied_at = start of the last pass that finished with nothing left to do; failed_at = last failed pass, cleared by a good one.';
