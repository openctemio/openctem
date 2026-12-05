-- A CI run closes findings only when every report it applied was a trusted
-- full scan that dropped nothing (docs/architecture/branch-only-findings.md,
-- "CI runs that close findings"). coverage_gaps counts the reports that were
-- not: partial or diff coverage, or an item rejected, held or in error.
-- A constant default: no table rewrite, existing runs read 0 and are never
-- re-judged.
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS coverage_gaps integer NOT NULL DEFAULT 0;
