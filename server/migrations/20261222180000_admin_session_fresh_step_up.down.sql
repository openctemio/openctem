ALTER TABLE admin_sessions
    DROP COLUMN IF EXISTS fresh_step_up_action,
    DROP COLUMN IF EXISTS fresh_step_up_at;
