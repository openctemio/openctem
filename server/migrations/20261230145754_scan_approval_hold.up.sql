-- The platform no longer lowers an organization's scan approval: "off" as the
-- platform's setting now means that the organization decides
-- (docs/architecture/scan-approval.md). An organization whose owner chose On
-- or Strict and that the platform kept off would hold its next scans for
-- approval at once. It stays off for 14 more days instead, and its owners are
-- told; every other organization is unchanged. The stored "off" values stay as
-- they are, so the version before this one still reads them.
--
-- lock-ok(dml): one pass over tenants (one row per organization), which
-- changes only the organizations kept off against their own choice.
ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS scan_approval_held_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS scan_approval_hold_notices SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS scan_approval_hold_told TEXT[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN tenants.scan_approval_held_until IS
    'Until then scan approval stays off (or at the least mode the platform set) whatever the owner chose; NULL: the choice applies';
COMMENT ON COLUMN tenants.scan_approval_hold_notices IS
    'How many of the two notices about the hold every owner got';
COMMENT ON COLUMN tenants.scan_approval_hold_told IS
    'Who already got the notice that is being sent: number, app or mail, user id; empty once every owner got it';

UPDATE tenants t
   SET scan_approval_held_until = now() + interval '14 days'
 WHERE t.settings->'scan_governance'->>'mode' IN ('on', 'strict')
   AND COALESCE(t.scan_approval_policy,
                (SELECT p.value->>'mode' FROM platform_settings p WHERE p.key = 'scan_approval_policy'),
                'tenant_controlled') = 'off';
