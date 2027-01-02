-- Validate the source check added by the migration before this one, in its own
-- transaction (server/docs/development/migrations.md, "Lock safety").
SET LOCAL lock_timeout = '5s';

ALTER TABLE scoring_changes VALIDATE CONSTRAINT chk_scoring_changes_source;
