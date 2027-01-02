-- A validated constraint cannot be made unvalidated again; the migration before
-- this one drops and re-adds it on the way down.
SELECT 1;
