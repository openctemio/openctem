-- Tracker history on the finding timeline: comments and status changes of a
-- linked tracker issue (Jira) are copied into the timeline of the issue's
-- findings, so nothing is lost when the tracker is no longer used.
--
-- tracker_history_imports records each tracker entry imported into a
-- finding, keyed by the tracker's own id (comment id, one key for the latest
-- edit of a comment, changelog id), so a redelivered webhook or a repeated
-- import adds nothing twice. source_updated_at is the tracker's edit time:
-- only a newer edit replaces the comment's one "edited" timeline entry. A new, empty table: no backfill, no lock on live tables.
--
-- Two timeline entry types are added (tracker_comment, tracker_status_changed);
-- the CHECK is re-added NOT VALID here and validated in the next migration.

CREATE TABLE IF NOT EXISTS tracker_history_imports (
    tenant_id       uuid         NOT NULL,
    finding_id      uuid         NOT NULL,
    integration_id  uuid         NOT NULL,
    kind            varchar(16)  NOT NULL,
    external_id     varchar(160) NOT NULL,
    issue_key       varchar(64)  NOT NULL DEFAULT '',
    activity_id     uuid,
    source_updated_at timestamptz,
    imported_at     timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_tracker_history_imports PRIMARY KEY (tenant_id, finding_id, integration_id, kind, external_id),
    CONSTRAINT fk_tracker_history_imports_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT fk_tracker_history_imports_finding FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT chk_tracker_history_imports_kind CHECK (kind IN ('comment', 'status'))
);

COMMENT ON TABLE tracker_history_imports IS
    'Tracker comments and status changes already copied into a finding timeline (idempotency keys).';

CREATE INDEX IF NOT EXISTS idx_tracker_history_imports_integration
    ON tracker_history_imports (tenant_id, integration_id);

-- Re-adding the CHECK takes a short exclusive lock on finding_activities:
-- give up quickly rather than queue behind long transactions.
SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    vals text[];
    added text[] := ARRAY['tracker_comment', 'tracker_status_changed'];
BEGIN
    SELECT array_agg(DISTINCT m[1]) INTO vals
    FROM pg_constraint c, regexp_matches(pg_get_constraintdef(c.oid), '''([a-z0-9_]+)''', 'g') AS m
    WHERE c.conname = 'chk_activity_type' AND c.conrelid = 'finding_activities'::regclass;
    IF vals IS NOT NULL AND NOT vals @> added THEN
        ALTER TABLE finding_activities DROP CONSTRAINT chk_activity_type;
        EXECUTE format('ALTER TABLE finding_activities ADD CONSTRAINT chk_activity_type CHECK (activity_type IN (%s)) NOT VALID',
            (SELECT string_agg(quote_literal(v), ', ' ORDER BY v) FROM (SELECT DISTINCT unnest(vals || added) AS v) u));
    END IF;
END;
$$;
