-- An asset hidden as archived or retired that a source reports again is alive:
-- it and its findings come back into view with a label, and a person decides.
-- Two more reasons say so (archived_seen, retired_seen); neither hides. The
-- person's archive or exclusion is not touched. Design:
-- docs/rfcs/RFC-054-scope-model.md, section 23.
--
-- Two new nullable columns, no rewrite and no backfill: for assets hidden
-- before this, out_of_scope_since stands in for hidden_since.
ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS hidden_since TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS hidden_kept_at TIMESTAMPTZ;

COMMENT ON COLUMN assets.hidden_since IS
    'Since when the asset has been archived or retired for the reason it has now; a sighting more than a day later means it was seen again. Written by the scope effects reconciler.';
COMMENT ON COLUMN assets.hidden_kept_at IS
    'When a person said that the asset stays hidden although it was seen again; it is not asked again until the reason changes.';

-- Since when a retired asset that is seen again reopens its closed findings: the
-- upgrade. What was closed before it stays closed until a person answers, so
-- the first pass changes no status and sends nothing. One row, no rewrite.
ALTER TABLE scope_effects_cutover
    ADD COLUMN IF NOT EXISTS seen_again_from TIMESTAMPTZ NOT NULL DEFAULT now();

COMMENT ON COLUMN scope_effects_cutover.seen_again_from IS
    'A finding closed as out of scope before this is not reopened because its retired asset was seen again, only when a person brings the asset back.';

ALTER TABLE assets DROP CONSTRAINT IF EXISTS chk_assets_out_of_scope;
ALTER TABLE assets
    ADD CONSTRAINT chk_assets_out_of_scope CHECK (
        (out_of_scope_kind IS NULL) = (out_of_scope_since IS NULL)
        AND (out_of_scope_kind IS NULL
             OR out_of_scope_kind IN ('not_ours', 'retired', 'do_not_scan', 'archived', 'retired_seen', 'archived_seen'))) NOT VALID;

CREATE OR REPLACE FUNCTION out_of_scope_hides(kind text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
    SELECT kind IS NOT NULL AND kind NOT IN ('do_not_scan', 'archived_seen', 'retired_seen')
$$;

COMMENT ON FUNCTION out_of_scope_hides(text) IS
    'Whether assets.out_of_scope_kind hides (not_ours, retired, archived; not do_not_scan, archived_seen, retired_seen) the asset, its findings and its exposures from default views and figures. The only place that decides it; never in an index, constraint or generated column.';
COMMENT ON COLUMN assets.out_of_scope_kind IS
    'Why the asset is out of scope (not_ours, retired, archived, do_not_scan; archived_seen and retired_seen: hidden by a person, then seen again); NULL when it is not. out_of_scope_hides() says which reasons hide. Derived by the scope effects reconciler; never authorizes a scan.';
