-- An unlock may also confirm one action on one target. The target is kept
-- beside the action of the fresh confirmation; NULL means the confirmation
-- names none. admin_sessions is small: a nullable column without a default is
-- a catalog-only change.
ALTER TABLE admin_sessions
    ADD COLUMN IF NOT EXISTS fresh_step_up_target text;
