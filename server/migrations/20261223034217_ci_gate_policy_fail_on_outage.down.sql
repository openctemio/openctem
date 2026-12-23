-- lock-ok(dml): a few policies per organization; only the removed field leaves the lists
UPDATE ci_gate_policies SET fields = array_remove(fields, 'fail_on_outage'),
    locked_fields = array_remove(locked_fields, 'fail_on_outage')
    WHERE 'fail_on_outage' = ANY (fields) OR 'fail_on_outage' = ANY (locked_fields);

ALTER TABLE ci_gate_policies DROP CONSTRAINT IF EXISTS chk_ci_gate_policies_fields;
-- lock-ok(constraint): a few policies per organization, the check takes milliseconds
ALTER TABLE ci_gate_policies ADD CONSTRAINT chk_ci_gate_policies_fields CHECK (
    fields <@ ARRAY['mode', 'fail_on_severity', 'new_findings_only', 'fail_on_kev', 'epss_threshold',
        'fixable_only', 'modes', 'allow_repo_policy', 'baseline_on_first_run', 'baseline_grace_days',
        'baseline_secrets_block']::text[]
    AND locked_fields <@ ARRAY['mode', 'fail_on_severity', 'new_findings_only', 'fail_on_kev', 'epss_threshold',
        'fixable_only', 'modes', 'allow_repo_policy', 'baseline_on_first_run', 'baseline_grace_days',
        'baseline_secrets_block']::text[]);

ALTER TABLE ci_gate_policies DROP COLUMN IF EXISTS fail_on_outage;
