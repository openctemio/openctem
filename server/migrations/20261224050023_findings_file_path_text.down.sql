-- Keeps the text column: narrowing it back to 1,000 characters would cut the
-- addresses stored since the up migration, and findings are matched on them.
-- The code before it reads and writes the text column unchanged. Nothing to undo.
SELECT 1;
