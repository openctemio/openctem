ALTER TABLE findings
    DROP COLUMN IF EXISTS reviewer_by,
    DROP COLUMN IF EXISTS reviewer_at,
    DROP COLUMN IF EXISTS reviewer_id;
