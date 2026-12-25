-- ci_unverified_refusals (down): one record per issuer and reason again, with
-- the sum of the counts and the cause seen last.
-- lock-ok(dml): a few rows per organization, only on a way back
UPDATE ci_unverified_refusals u
SET count = s.total, first_seen = s.first_seen
FROM (SELECT tenant_id, issuer, reason, sum(count) AS total, min(first_seen) AS first_seen
      FROM ci_unverified_refusals GROUP BY tenant_id, issuer, reason) s
WHERE u.tenant_id = s.tenant_id AND u.issuer = s.issuer AND u.reason = s.reason;

-- lock-ok(dml): a few rows per organization, only on a way back
DELETE FROM ci_unverified_refusals u
USING ci_unverified_refusals n
WHERE n.tenant_id = u.tenant_id AND n.issuer = u.issuer AND n.reason = u.reason
  AND (n.last_seen, n.cause) > (u.last_seen, u.cause);

ALTER TABLE ci_unverified_refusals DROP CONSTRAINT IF EXISTS ci_unverified_refusals_pkey;
-- lock-ok(index): a few rows per organization, the key is built in milliseconds
ALTER TABLE ci_unverified_refusals ADD CONSTRAINT ci_unverified_refusals_pkey PRIMARY KEY (tenant_id, issuer, reason);

COMMENT ON TABLE ci_unverified_refusals IS
    'CI token exchanges refused before verification, per tenant, issuer and reason (bounded, no token contents).';
