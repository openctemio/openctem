-- The older version does not know this kind; the key, title and fix stay, so the
-- action and its tasks go on as a fix a person named.
UPDATE remediation_actions SET kind = 'manual', updated_at = now() WHERE kind = 'control';
ALTER TABLE remediation_actions
    DROP CONSTRAINT IF EXISTS chk_remediation_actions_kind,
    ADD CONSTRAINT chk_remediation_actions_kind CHECK (kind IN ('upgrade', 'rotate', 'sol', 'manual'));
