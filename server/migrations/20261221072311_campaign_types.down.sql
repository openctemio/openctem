ALTER TABLE remediation_campaigns DROP CONSTRAINT IF EXISTS chk_remediation_campaigns_type, DROP COLUMN IF EXISTS type;
ALTER TABLE pentest_campaigns DROP CONSTRAINT IF EXISTS chk_pentest_campaigns_type, DROP COLUMN IF EXISTS type;
