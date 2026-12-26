ALTER TABLE ci_unverified_refusals DROP CONSTRAINT IF EXISTS ci_unverified_refusals_token_text;
ALTER TABLE ci_unverified_refusals
    DROP COLUMN IF EXISTS last_repository,
    DROP COLUMN IF EXISTS last_audience;

COMMENT ON TABLE ci_unverified_refusals IS
    'CI token exchanges refused before verification, per tenant, issuer, reason and cause (bounded, no token contents).';
