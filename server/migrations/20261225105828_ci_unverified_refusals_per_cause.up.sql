-- ci_unverified_refusals: one record per cause. One row held every cause of an
-- issuer and kept only the last one, so a token with a wrong signature changed
-- the count and the cause of the refusals an administrator has to act on.
-- The table holds a few rows per organization: rebuilding its key takes
-- milliseconds. Existing rows keep their count under the cause seen last.
-- expand-contract-ok: a server of the previous version only loses a count while it still runs; the answer to the job does not depend on this table
ALTER TABLE ci_unverified_refusals DROP CONSTRAINT IF EXISTS ci_unverified_refusals_pkey;
-- lock-ok(index): a few rows per organization, the key is built in milliseconds
ALTER TABLE ci_unverified_refusals ADD CONSTRAINT ci_unverified_refusals_pkey PRIMARY KEY (tenant_id, issuer, reason, cause);

COMMENT ON TABLE ci_unverified_refusals IS
    'CI token exchanges refused before verification, per tenant, issuer, reason and cause (bounded, no token contents).';
