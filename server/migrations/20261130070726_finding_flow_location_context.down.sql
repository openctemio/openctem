ALTER TABLE finding_flow_locations
    DROP COLUMN IF EXISTS context_start_line,
    DROP COLUMN IF EXISTS context_snippet;
