-- Nobody can use AI any more until an administrator chooses who
-- (docs/specs/ai-access-list.md). This says during the upgrade how many people
-- that concerns, and tells the owners and administrators of the organizations
-- where somebody used AI in the last 30 days, once. A new installation has none.
-- lock-ok(dml): adds one row for each owner and administrator, no row changes.
DO $$
DECLARE
    people bigint; organizations bigint;
BEGIN
    CREATE TEMPORARY TABLE ai_used_lately ON COMMIT DROP AS
    SELECT x.tenant_id, count(DISTINCT x.user_id) AS people
    FROM (
        SELECT r.tenant_id, r.requested_by AS user_id FROM ai_triage_results r
        WHERE r.requested_by IS NOT NULL AND r.requested_at > now() - interval '30 days'
        UNION
        SELECT r.tenant_id, r.triggered_by FROM ai_runs r
        WHERE r.triggered_by IS NOT NULL AND r.created_at > now() - interval '30 days'
        UNION
        SELECT c.tenant_id, c.user_id FROM ai_assistant_conversations c WHERE c.updated_at > now() - interval '30 days'
    ) x
    JOIN tenant_members m ON m.tenant_id = x.tenant_id AND m.user_id = x.user_id AND m.status = 'active'
    GROUP BY x.tenant_id;

    INSERT INTO notifications (tenant_id, audience, audience_id, notification_type, title, body, severity,
                               resource_type, url, message_code, message_params)
    SELECT l.tenant_id, 'user', m.user_id, 'member_lifecycle', 'Choose who can use AI',
           'People who used AI in the last 30 days: ' || l.people || '. Nobody can use it now until you choose who.',
           'high', 'membership', '/settings/ai/access', 'ai_access.choose', jsonb_build_object('count', l.people)
    FROM ai_used_lately l
    JOIN tenant_members m ON m.tenant_id = l.tenant_id AND m.status = 'active'
    JOIN users u ON u.id = m.user_id AND u.status = 'active'
    JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id AND ver.role IN ('owner', 'admin');

    SELECT COALESCE(sum(l.people), 0), count(*) INTO people, organizations FROM ai_used_lately l;
    RAISE NOTICE 'who can use AI: % people in % organizations used AI in the last 30 days. Nobody can use AI after the upgrade until an administrator chooses who (Settings, AI, Who can use AI).', people, organizations;
END $$;
