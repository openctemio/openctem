-- A data flow step keeps the code around it: the lines a producer with the
-- scanned source (CI job, sensor) read before and after the step, and the
-- file line they start at (CTIS data flow location context_snippet,
-- context_start_line). Nullable columns without a default: a catalog-only
-- change, no rewrite of finding_flow_locations and no backfill. Steps stored
-- before keep NULL and show their one line.
ALTER TABLE finding_flow_locations
    ADD COLUMN IF NOT EXISTS context_snippet text,
    ADD COLUMN IF NOT EXISTS context_start_line integer;

COMMENT ON COLUMN finding_flow_locations.context_snippet IS 'Code around the step (about five lines on each side), credentials masked';
COMMENT ON COLUMN finding_flow_locations.context_start_line IS 'File line context_snippet starts at';
