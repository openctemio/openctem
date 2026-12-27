-- Gate policy setting "Fail the job when OpenCTEM cannot be reached"
-- (docs/specs/ci-fail-on-outage.md). Off for every existing policy.
--
-- Live impact: a constant default, so no row is rewritten. The table holds a
-- few policies per organization.
-- expand-contract-ok: the field list only widens; the old API never writes the new value

ALTER TABLE ci_gate_policies ADD COLUMN IF NOT EXISTS fail_on_outage BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE ci_gate_policies DROP CONSTRAINT IF EXISTS chk_ci_gate_policies_fields;
-- lock-ok(constraint): a few policies per organization, the check takes milliseconds
ALTER TABLE ci_gate_policies ADD CONSTRAINT chk_ci_gate_policies_fields CHECK (
    fields <@ ARRAY['mode', 'fail_on_severity', 'new_findings_only', 'fail_on_kev', 'epss_threshold',
        'fixable_only', 'modes', 'allow_repo_policy', 'baseline_on_first_run', 'baseline_grace_days',
        'baseline_secrets_block', 'fail_on_outage']::text[]
    AND locked_fields <@ ARRAY['mode', 'fail_on_severity', 'new_findings_only', 'fail_on_kev', 'epss_threshold',
        'fixable_only', 'modes', 'allow_repo_policy', 'baseline_on_first_run', 'baseline_grace_days',
        'baseline_secrets_block', 'fail_on_outage']::text[]);

COMMENT ON COLUMN ci_gate_policies.fail_on_outage IS 'A CI job fails when the platform cannot be reached after it signed in; counts only in mode enforce.';
