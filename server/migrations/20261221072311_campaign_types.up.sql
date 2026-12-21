-- Campaign types (docs/architecture/campaigns.md): every campaign carries the
-- key of its template inside its kind. Test campaigns (pentest_campaigns)
-- default to 'pentest', Fix campaigns (remediation_campaigns) to 'fix', so
-- every existing row keeps its meaning. The key list lives in code
-- (pkg/domain/campaign) and extensions may add keys, so the database checks
-- only the key's shape. No data changes: a column added with a constant
-- default is a catalog change. The CHECKs are added NOT VALID (no table scan
-- under the lock); the next migration validates them.
ALTER TABLE pentest_campaigns
    ADD COLUMN IF NOT EXISTS type varchar(32) NOT NULL DEFAULT 'pentest',
    ADD CONSTRAINT chk_pentest_campaigns_type CHECK (type ~ '^[a-z][a-z0-9_]{0,31}$') NOT VALID;

ALTER TABLE remediation_campaigns
    ADD COLUMN IF NOT EXISTS type varchar(32) NOT NULL DEFAULT 'fix',
    ADD CONSTRAINT chk_remediation_campaigns_type CHECK (type ~ '^[a-z][a-z0-9_]{0,31}$') NOT VALID;

COMMENT ON COLUMN pentest_campaigns.type IS 'Test-kind campaign type key (pentest, red_team, bug_bounty, ...); pkg/domain/campaign.';
COMMENT ON COLUMN remediation_campaigns.type IS 'Fix-kind campaign type key (fix, emergency); pkg/domain/campaign.';
