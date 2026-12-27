-- A console action that asks for its own fresh confirmation takes a security-key
-- answer given for exactly that action. It is recorded apart from step_up_at,
-- which stands for the five-minute window. admin_sessions is small: nullable
-- columns without a default are a catalog-only change.
ALTER TABLE admin_sessions
    ADD COLUMN IF NOT EXISTS fresh_step_up_at timestamptz,
    ADD COLUMN IF NOT EXISTS fresh_step_up_action text;
