-- Posting on public repositories (docs/architecture/ci-runner-identity.md,
-- "Public repositories"): what a CI run knew of its repository's visibility,
-- and until when an older run's verdict may be posted again because the
-- repository became public.
--
-- Live impact: two columns, catalog change only (a constant default and a
-- nullable column). No data is changed.
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS visibility VARCHAR(10) NOT NULL DEFAULT '';
ALTER TABLE ci_runs ADD COLUMN IF NOT EXISTS repost_until TIMESTAMPTZ;
COMMENT ON COLUMN ci_runs.visibility IS 'public, internal or private as the job''s signed token said; empty when it did not say';
COMMENT ON COLUMN ci_runs.repost_until IS 'The verdict is posted again until then, only to rewrite the comment for a public repository';
