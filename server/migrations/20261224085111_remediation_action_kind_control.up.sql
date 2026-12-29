-- A benchmark control that fails on several assets is one fix: its suggestion can
-- be accepted, so the action table holds this kind too. No row changes.
-- lock-ok(constraint): one row per accepted fix, made by a person or by a leaked secret of a CI run; every row already passes the narrower check, so testing them takes milliseconds.
ALTER TABLE remediation_actions
    DROP CONSTRAINT IF EXISTS chk_remediation_actions_kind,
    ADD CONSTRAINT chk_remediation_actions_kind CHECK (kind IN ('upgrade', 'rotate', 'sol', 'control', 'manual'));
