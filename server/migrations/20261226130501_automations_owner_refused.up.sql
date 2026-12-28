-- When a step of the automation was first refused because of its owner, so that the
-- administrators hear of it once. NULL: no step is.
SET LOCAL lock_timeout = '5s';
ALTER TABLE automations ADD COLUMN IF NOT EXISTS owner_refused_at timestamptz NULL;
COMMENT ON COLUMN automations.owner_refused_at IS
    'First refusal of a step because of the owner (no owner, left, permission missing). NULL: none since the owner changed or may run every step.';
