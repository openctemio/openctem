-- Switches for what OpenCTEM writes to existing tickets
-- (docs/specs/ticket-sync-switches.md), beside finding_follows_ticket.
--
-- Upgrade: each connection keeps doing what it does today. A published finding
-- mapping moves its tickets whatever ticketing.sync_enabled says; tickets of
-- other projects, and every comment, follow ticketing.sync_enabled.
--
-- Live impact: constant defaults, so no table rewrite; at most one row per Jira
-- connection is added or completed. integrations, mappings and links are read,
-- never changed, and finding_follows_ticket is not touched.

ALTER TABLE ticketing_sync_settings
    ADD COLUMN IF NOT EXISTS ticket_follows_finding boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS ticket_follows_unmapped boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS check_result_comments boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN ticketing_sync_settings.ticket_follows_finding IS
    'A move of a finding moves its ticket; off stops every such move and its comment.';
COMMENT ON COLUMN ticketing_sync_settings.ticket_follows_unmapped IS
    'Also in projects without a published finding mapping; counts only while ticket_follows_finding is on.';
COMMENT ON COLUMN ticketing_sync_settings.check_result_comments IS
    'Retest and scan results are posted as comments on the ticket.';

INSERT INTO ticketing_sync_settings
    (tenant_id, integration_id, ticket_follows_finding, ticket_follows_unmapped, check_result_comments)
SELECT today.tenant_id, today.id, true, today.switch_on, today.switch_on
FROM (
    SELECT i.tenant_id, i.id,
           -- Only the JSON value true counts, as the API has always read it.
           COALESCE(i.config -> 'ticketing' -> 'sync_enabled' = 'true'::jsonb, false) AS switch_on,
           EXISTS (
               SELECT 1 FROM ticket_mapping_profiles p
               WHERE p.tenant_id = i.tenant_id AND p.integration_id = i.id
                 AND p.object_kind = 'finding' AND p.published_version > 0
           ) AS mapped
    FROM integrations i
    WHERE i.provider = 'jira'
) today
WHERE today.switch_on OR today.mapped
ON CONFLICT (tenant_id, integration_id) DO UPDATE
    SET ticket_follows_finding = EXCLUDED.ticket_follows_finding,
        ticket_follows_unmapped = EXCLUDED.ticket_follows_unmapped,
        check_result_comments = EXCLUDED.check_result_comments;
