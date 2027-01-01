-- second_person_settings (up)
-- A second person becomes a choice per matter. An organization that saved a
-- strict finding approval level (or holds a lowering of one that still
-- waits) keeps what it asked for, written out as explicit switches; one that
-- asked to review a content source keeps that too. Every other organization
-- is left as it is, and a switch already chosen is never changed. Running it
-- again changes nothing.
-- lock-ok(dml): tenants holds one row per organization and only the rows of organizations that chose a second person are written
UPDATE tenants t
SET settings = jsonb_set(t.settings, '{second_person}',
        '{"asset_owner":true,"ai_requests":true,"verify_fix":true,"bulk_limit":true}'::jsonb
        || COALESCE(t.settings -> 'second_person', '{}'::jsonb), true)
WHERE COALESCE(jsonb_typeof(t.settings -> 'second_person'), 'object') = 'object'
  AND NOT COALESCE(t.settings -> 'second_person', '{}'::jsonb)
      ?& ARRAY['asset_owner', 'ai_requests', 'verify_fix', 'bulk_limit']
  AND EXISTS (
        SELECT 1
        FROM (VALUES
                (t.settings -> 'finding_approvals' ->> 'fp_approval',
                 t.settings -> 'finding_approvals' ->> 'pending_fp_approval',
                 t.settings -> 'finding_approvals' ->> 'pending_fp_approval_at'),
                (t.settings -> 'finding_approvals' ->> 'accept_approval',
                 t.settings -> 'finding_approvals' ->> 'pending_accept_approval',
                 t.settings -> 'finding_approvals' ->> 'pending_accept_approval_at')
             ) AS level(stored, pending, pending_at)
        -- The level in force: a waiting lower one only once its time has come.
        WHERE CASE
                  WHEN COALESCE(level.pending, '') <> ''
                   AND level.pending_at ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$'
                  THEN CASE WHEN level.pending_at::timestamptz <= now() THEN level.pending ELSE level.stored END
                  ELSE level.stored
              END IN ('all', 'high_and_above'));

-- lock-ok(dml): the same small table; only organizations that review one of their own content sources
UPDATE tenants t
SET settings = jsonb_set(COALESCE(t.settings, '{}'::jsonb), '{second_person}',
        '{"content_source":true}'::jsonb || COALESCE(t.settings -> 'second_person', '{}'::jsonb), true)
WHERE COALESCE(jsonb_typeof(t.settings -> 'second_person'), 'object') = 'object'
  AND NOT COALESCE(t.settings -> 'second_person', '{}'::jsonb) ? 'content_source'
  AND EXISTS (
        SELECT 1 FROM content_sources s
        WHERE s.tenant_id = t.id AND s.scope = 'tenant' AND s.promotion_policy = 'review');
