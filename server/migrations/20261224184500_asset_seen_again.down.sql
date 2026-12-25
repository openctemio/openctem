-- Assets seen again go back to the reason they had. The reconciler of that
-- version hides their findings and exposures again.
-- lock-ok(dml): only the few archived or retired assets that were seen again.
UPDATE assets SET out_of_scope_kind = replace(out_of_scope_kind, '_seen', '')
WHERE out_of_scope_kind IN ('archived_seen', 'retired_seen');

CREATE OR REPLACE FUNCTION out_of_scope_hides(kind text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
    SELECT kind IS NOT NULL AND kind <> 'do_not_scan'
$$;

COMMENT ON FUNCTION out_of_scope_hides(text) IS
    'Whether assets.out_of_scope_kind hides (not_ours, retired, archived; not do_not_scan) the asset, its findings and its exposures from default views and figures. The only place that decides it; never in an index, constraint or generated column.';
COMMENT ON COLUMN assets.out_of_scope_kind IS
    'Why the asset is out of scope (not_ours, retired, archived, do_not_scan); NULL when it is not. out_of_scope_hides() says which reasons hide. Derived by the scope effects reconciler; never authorizes a scan.';

ALTER TABLE assets DROP CONSTRAINT IF EXISTS chk_assets_out_of_scope;
ALTER TABLE assets
    ADD CONSTRAINT chk_assets_out_of_scope CHECK (
        (out_of_scope_kind IS NULL) = (out_of_scope_since IS NULL)
        AND (out_of_scope_kind IS NULL
             OR out_of_scope_kind IN ('not_ours', 'retired', 'do_not_scan', 'archived'))) NOT VALID;

ALTER TABLE assets
    DROP COLUMN IF EXISTS hidden_kept_at,
    DROP COLUMN IF EXISTS hidden_since;

ALTER TABLE scope_effects_cutover DROP COLUMN IF EXISTS seen_again_from;
