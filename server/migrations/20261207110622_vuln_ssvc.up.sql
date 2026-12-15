-- CISA SSVC values (the "ssvc" stream of the vulnerability release's intel
-- manifest): the SSVC decision points of the CISA ADP container of each CVE
-- List record. Global reference data like kev_catalog and epss_scores (no
-- tenant column, no tenant-facing write): the release importer replaces the
-- set, the alert planner reads exploitation per CVE.
--
-- Live impact: new empty tables and one new column with a constant default
-- (no table rewrite); filled by the next release import that carries the
-- stream. The first apply emits no events (the emitter records a baseline).

CREATE TABLE IF NOT EXISTS vuln_ssvc (
    cve_id           varchar(30) PRIMARY KEY,
    exploitation     text        NOT NULL CHECK (exploitation IN ('none', 'poc', 'active')),
    automatable      text        NOT NULL DEFAULT '' CHECK (automatable IN ('', 'yes', 'no')),
    technical_impact text        NOT NULL DEFAULT '' CHECK (technical_impact IN ('', 'partial', 'total')),
    -- The CISA container's own date (dateUpdated).
    updated_at       timestamptz NOT NULL,
    synced_at        timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE vuln_ssvc IS
    'CISA ADP SSVC decision points per CVE, from the signed vulnerability release (ssvc stream); global, replaced as a whole by each newer stream';

-- The copy held: one row. as_of is the stream's data date; a stream is
-- applied only when newer.
CREATE TABLE IF NOT EXISTS vuln_ssvc_state (
    singleton  boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    as_of      timestamptz NOT NULL,
    sequence   bigint      NOT NULL,
    records    integer     NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE vuln_ssvc_state IS
    'Data date and release sequence of the SSVC stream held in vuln_ssvc (one row)';

-- What the event emitter last saw: 0 none or no entry, 1 poc, 2 active.
ALTER TABLE vuln_event_state ADD COLUMN IF NOT EXISTS ssvc_rank smallint NOT NULL DEFAULT 0;

-- The emitter's progress for the stream, and its event kind.
ALTER TABLE vuln_event_cursors DROP CONSTRAINT IF EXISTS vuln_event_cursors_name_check;
-- lock-ok(constraint): vuln_event_cursors holds one row per event stream (five at most); checking it under the lock is instant.
ALTER TABLE vuln_event_cursors ADD CONSTRAINT vuln_event_cursors_name_check
    CHECK (name IN ('corpus', 'kev', 'epss', 'planner', 'ssvc'));

ALTER TABLE vuln_events DROP CONSTRAINT IF EXISTS vuln_events_kind_check;
ALTER TABLE vuln_events ADD CONSTRAINT vuln_events_kind_check CHECK (kind IN ('published', 'ranges_added', 'ranges_widened',
    'severity_up', 'kev_added', 'epss_crossed', 'rejected', 'card_published', 'card_updated', 'card_withdrawn', 'ssvc_raised')) NOT VALID;
-- VALIDATE runs in its own migration (vuln_ssvc_kind_validate): here it
-- would scan vuln_events under the ACCESS EXCLUSIVE lock of the ALTER above.
