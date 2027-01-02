-- What the remediation list orders by, kept on each task by the recompute.
-- Additive: no row is rewritten. top_priority stays NULL until the recompute
-- reaches the task, which it does on its next runs.
--
--   top_priority  rank of the most urgent open finding (lower is more urgent)
--   exploited     an open finding's weakness is exploited in the wild
--   blocked       the task cannot be worked (nothing sets it yet)
--   public_repo   an open secret is in a public repository
ALTER TABLE remediation_tasks
    ADD COLUMN IF NOT EXISTS top_priority smallint,
    ADD COLUMN IF NOT EXISTS exploited boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS blocked boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS public_repo boolean NOT NULL DEFAULT false;
