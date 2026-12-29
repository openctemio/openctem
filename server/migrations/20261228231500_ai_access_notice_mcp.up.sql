-- Outside AI applications need their person on the list of who can use AI too
-- (docs/specs/ai-access-list.md). The notice of 20261226101120 counted only the
-- AI inside the product. This tells the owners and administrators of the
-- organizations where somebody used AI only over MCP in the last 30 days, once:
-- not who has that notice already, and not where somebody can use AI by now.
-- A connection never used counts by the day it was made. A key counts when the
-- audit log has a call of it over MCP.
-- lock-ok(dml): adds one row for each owner and administrator, no row changes.
DO $$
DECLARE
    people bigint; organizations bigint;
BEGIN
    CREATE TEMPORARY TABLE ai_used_over_mcp ON COMMIT DROP AS
    SELECT x.tenant_id, count(DISTINCT x.user_id) AS people
    FROM (
        SELECT g.tenant_id, g.user_id FROM mcp_oauth_grants g
        WHERE COALESCE(g.last_used_at, g.created_at) > now() - interval '30 days'
        UNION
        SELECT k.tenant_id, k.user_id FROM api_keys k
        WHERE k.user_id IS NOT NULL AND k.last_used_at > now() - interval '30 days'
          AND EXISTS (SELECT 1 FROM audit_logs a
                      WHERE a.actor_id = k.user_id AND a.tenant_id = k.tenant_id AND a.logged_at > now() - interval '30 days'
                        AND a.action IN ('mcp.tool_called', 'mcp.prompt_gotten') AND a.metadata ->> 'api_key_id' = k.id::text)
    ) x
    JOIN tenant_members m ON m.tenant_id = x.tenant_id AND m.user_id = x.user_id AND m.status = 'active'
                         AND (m.expires_at IS NULL OR m.expires_at > now())
    JOIN users u ON u.id = x.user_id AND u.status = 'active' AND u.kind <> 'service'
    WHERE NOT EXISTS (SELECT 1 FROM v_user_role_grants v
                      JOIN roles ro ON ro.id = v.role_id AND ro.tenant_id = v.tenant_id AND ro.ai_level IS NOT NULL
                      WHERE v.tenant_id = x.tenant_id)
    GROUP BY x.tenant_id;

    INSERT INTO notifications (tenant_id, audience, audience_id, notification_type, title, body, severity,
                               resource_type, url, message_code, message_params)
    SELECT l.tenant_id, 'user', m.user_id, 'member_lifecycle', 'Choose who can use AI',
           'People who used AI in the last 30 days: ' || l.people || '. Nobody can use it now until you choose who.',
           'high', 'membership', '/settings/ai/access', 'ai_access.choose',
           jsonb_build_object('count', l.people, 'over', 'mcp')
    FROM ai_used_over_mcp l
    JOIN tenant_members m ON m.tenant_id = l.tenant_id AND m.status = 'active'
    JOIN users u ON u.id = m.user_id AND u.status = 'active'
    JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id AND ver.role IN ('owner', 'admin')
    WHERE NOT EXISTS (SELECT 1 FROM notifications n
                      WHERE n.tenant_id = l.tenant_id AND n.audience = 'user' AND n.audience_id = m.user_id
                        AND n.message_code = 'ai_access.choose');

    SELECT COALESCE(sum(l.people), 0), count(*) INTO people, organizations FROM ai_used_over_mcp l;
    RAISE NOTICE 'who can use AI: % people in % organizations used AI over MCP in the last 30 days. Nobody can use AI after the upgrade until an administrator chooses who (Settings, AI, Who can use AI).', people, organizations;
END $$;
