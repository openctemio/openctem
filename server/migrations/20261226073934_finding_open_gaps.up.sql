-- The periods in which a finding did not count as open although it did before or
-- after (docs/specs/figures-agree.md).
--
-- Before, a finding closed months ago and reopened today left no trace of the
-- time in between on its row: the daily facts drew it as open all along, so five
-- reopened findings gave "no change" while the open count went up by five.
--
-- One row per period: closed until it was reopened, or held until it was
-- released or closed. gap_until is NULL while a hold lasts. A finding that never left the
-- open count, or left it for good, has no row. Every cycle keeps its own row.
--
-- Not read from finding_activities: a hold has no entry there, and the entry
-- of a person's move is written after the move is committed, so a count taken in
-- between would miss it. This table is written by the same statement as the
-- change. Periods from before this migration are not known and stay absent; each
-- organization that exists now gets the time from which they are recorded, so a
-- figure that reaches back further can say so. One created later needs none.
--
-- A trigger, not the callers: status and held state are written by many
-- statements (a person, a bulk change, an import, a merge, a hold), and none
-- can miss it. No column list, so a value another trigger sets counts too.
-- Deleting the finding or the organization deletes its rows.
--
-- Live impact: one nullable column and one row per organization in
-- dash_fact_status, one new table, one trigger on findings that runs only for a row
-- whose status or held state changes (never for an insert).
CREATE TABLE IF NOT EXISTS finding_open_gaps (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  uuid        NOT NULL,
    finding_id uuid        NOT NULL,
    -- closed: it ended by reopening. held: by releasing or closing the finding.
    -- merged: the finding took over the earlier first-seen date of one merged
    -- into it, and was itself not found before gap_until.
    kind       text        NOT NULL,
    gap_from   timestamptz NOT NULL,
    gap_until  timestamptz,
    CONSTRAINT fk_finding_open_gaps_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_open_gaps_finding FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_finding_open_gaps_kind CHECK (kind IN ('closed', 'held', 'merged')),
    CONSTRAINT chk_finding_open_gaps_order CHECK (gap_until IS NULL OR gap_until >= gap_from)
);
CREATE INDEX IF NOT EXISTS idx_finding_open_gaps_finding ON finding_open_gaps (tenant_id, finding_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_finding_open_gaps_lasting ON finding_open_gaps (tenant_id, finding_id) WHERE gap_until IS NULL;

COMMENT ON TABLE finding_open_gaps IS
    'Periods in which a finding did not count as open: closed until reopened, held until released or closed (gap_until NULL while it lasts), or not found yet itself when a merge gave it an earlier first-seen date (merged). Written by record_finding_open_gap and the finding merge.';

CREATE OR REPLACE FUNCTION record_finding_open_gap()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    new_open  boolean := is_open_finding_status(NEW.status);
    was_held  boolean := is_open_finding_status(OLD.status) AND OLD.verification_state = 'held';
    now_held  boolean := new_open AND NEW.verification_state = 'held';
    until     timestamptz;
BEGIN
    IF was_held AND NOT now_held THEN
        -- Released, or closed while it was held: the hold ends with the close.
        until := CASE WHEN new_open THEN NOW() ELSE LEAST(COALESCE(NEW.resolved_at, NOW()), NOW()) END;
        UPDATE finding_open_gaps SET gap_until = GREATEST(until, gap_from)
        WHERE finding_id = NEW.id AND tenant_id = NEW.tenant_id AND gap_until IS NULL;
        IF NOT FOUND THEN -- held since it was found
            INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from, gap_until)
            VALUES (NEW.tenant_id, NEW.id, 'held', LEAST(COALESCE(OLD.first_detected_at, OLD.created_at), until), until);
        END IF;
        RETURN NULL;
    END IF;
    IF new_open AND OLD.status IN ('resolved', 'false_positive', 'accepted', 'duplicate') THEN
        until := NOW();
        INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from, gap_until)
        VALUES (NEW.tenant_id, NEW.id, 'closed', LEAST(COALESCE(OLD.resolved_at, until), until), until);
    ELSIF was_held OR NOT is_open_finding_status(OLD.status) THEN
        -- Still held, or a draft that is published: nothing began.
        RETURN NULL;
    END IF;
    IF now_held THEN
        -- A lasting row left behind (a restore with triggers off) must not
        -- refuse the hold itself.
        INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from) VALUES (NEW.tenant_id, NEW.id, 'held', NOW())
        ON CONFLICT (tenant_id, finding_id) WHERE gap_until IS NULL DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE TRIGGER trg_findings_record_open_gap
    AFTER UPDATE ON findings
    FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.verification_state IS DISTINCT FROM NEW.verification_state)
    EXECUTE FUNCTION record_finding_open_gap();

ALTER TABLE dash_fact_status ADD COLUMN IF NOT EXISTS change_known_since timestamptz;
COMMENT ON COLUMN dash_fact_status.change_known_since IS
    'Reopened and held findings are recorded from this time on; NULL when they always were.';
INSERT INTO dash_fact_status AS s (tenant_id, change_known_since)
SELECT id, NOW() FROM tenants WHERE id <> '00000000-0000-0000-0000-000000000000'
ON CONFLICT (tenant_id) DO UPDATE SET change_known_since = EXCLUDED.change_known_since
    WHERE s.change_known_since IS NULL;
