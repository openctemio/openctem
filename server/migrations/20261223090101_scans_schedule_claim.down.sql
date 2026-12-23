-- expand-contract-ok: down migration; drops only the columns the up added
ALTER TABLE scans
    DROP COLUMN IF EXISTS schedule_claim_attempts,
    DROP COLUMN IF EXISTS schedule_claim_until,
    DROP COLUMN IF EXISTS schedule_claim_for;
