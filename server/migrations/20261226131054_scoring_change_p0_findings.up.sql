-- The findings a scoring change made P0. Its one summary names how many and
-- links to the list of exactly these (docs/architecture/scoring-versions.md,
-- "No alert storms"). Written with the counts of scoring_change_impacts.
--
-- A change sends at most two summaries to an organization; summaries_sent
-- counts them.
--
-- Live impact: a new, empty table and a column with a constant default (no
-- table rewrite).
ALTER TABLE scoring_change_impacts
    ADD COLUMN IF NOT EXISTS summaries_sent smallint NOT NULL DEFAULT 0;

COMMENT ON COLUMN scoring_change_impacts.summaries_sent IS
    'Summary notifications sent for this change; after the second one the change is closed.';

CREATE TABLE IF NOT EXISTS scoring_change_p0_findings (
    tenant_id         uuid   NOT NULL,
    scoring_change_id bigint NOT NULL,
    finding_id        uuid   NOT NULL,
    CONSTRAINT pk_scoring_change_p0_findings PRIMARY KEY (tenant_id, scoring_change_id, finding_id),
    CONSTRAINT fk_scoring_change_p0_findings_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT fk_scoring_change_p0_findings_change FOREIGN KEY (scoring_change_id) REFERENCES scoring_changes (id) ON DELETE CASCADE,
    CONSTRAINT fk_scoring_change_p0_findings_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE
);

-- Deleting a finding looks its rows up by finding.
CREATE INDEX IF NOT EXISTS ix_scoring_change_p0_findings_finding
    ON scoring_change_p0_findings (finding_id);

COMMENT ON TABLE scoring_change_p0_findings IS
    'The findings a scoring change made P0: what the link of its summary notification lists.';
