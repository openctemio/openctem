-- Whether the organization keeps the built-in CI gate in enforce mode (the
-- mode every organization had before warn became the default). NULL means
-- not decided yet: the API decides it once, from the runs judged before the
-- cutoff (2026-12-18 UTC), and stores it. The column is added without a
-- default and without touching a row, so the change is a catalog update only.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS ci_builtin_enforce boolean;
