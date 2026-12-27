-- Bounded claim: the poll, the claim and the heartbeat doorbell of an organization's sensor read the
-- pending queue as streams (placement, run, tool, priority, target-count size), oldest first in
-- each, instead of gating and sorting every pending command (docs/architecture/job-dispatch.md,
-- "Fair order"). The expressions are the stream columns in
-- internal/infra/postgres/command_bounded_claim.go; the texts are cut at 64 characters, so an entry
-- always fits an index page.
--
-- Live impact: built CONCURRENTLY (no write lock on commands); the only statement in this file
-- because CONCURRENTLY cannot run inside a transaction. The index holds only commands waiting for
-- an organization's own sensors. No data changes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_commands_claim_streams
    ON commands (
        tenant_id,
        COALESCE(sensor_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(scan_zone_id, '00000000-0000-0000-0000-000000000000'::uuid),
        ("left"(COALESCE(payload->>'scan_run_id', ''), 64) COLLATE "C"),
        ("left"(COALESCE(COALESCE(NULLIF(payload->>'scanner', ''), NULLIF(payload->>'preferred_tool', '')), ''), 64) COLLATE "C"),
        (COALESCE(priority, '')::text COLLATE "C"),
        char_length((CASE WHEN jsonb_typeof(payload->'targets') = 'array' THEN jsonb_array_length(payload->'targets') ELSE 1 END)::text),
        created_at,
        id
    )
    WHERE status = 'pending' AND NOT COALESCE(is_platform_job, FALSE);
