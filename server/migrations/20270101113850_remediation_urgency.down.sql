ALTER TABLE remediation_tasks
    DROP COLUMN IF EXISTS top_priority,
    DROP COLUMN IF EXISTS exploited,
    DROP COLUMN IF EXISTS blocked,
    DROP COLUMN IF EXISTS public_repo;
