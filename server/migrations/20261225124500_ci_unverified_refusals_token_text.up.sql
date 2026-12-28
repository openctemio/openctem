-- ci_unverified_refusals: the audience and the repository of the last refused
-- token, for signed refusals of the organization's own CI server. Text from
-- outside: the server makes it plain and short, the check bounds it.
-- The table holds a few rows per organization.
ALTER TABLE ci_unverified_refusals
    ADD COLUMN IF NOT EXISTS last_audience TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_repository TEXT NOT NULL DEFAULT '';
-- lock-ok(constraint): a few rows per organization, checked in milliseconds
ALTER TABLE ci_unverified_refusals
    ADD CONSTRAINT ci_unverified_refusals_token_text
    CHECK (octet_length(last_audience) <= 255 AND octet_length(last_repository) <= 255);

COMMENT ON TABLE ci_unverified_refusals IS
    'CI token exchanges refused before verification, per tenant, issuer, reason and cause (bounded; of a signed token of the own CI server the audience and the repository, no other token contents).';
