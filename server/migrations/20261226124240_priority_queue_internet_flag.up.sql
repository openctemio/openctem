-- The priority class counts an asset that was reached from the internet
-- (assets.is_internet_accessible), so a change of that flag queues the asset's
-- open findings like a change of its exposure. Trigger DDL only: no backfill.
DROP TRIGGER IF EXISTS trg_assets_priority_update ON assets;
CREATE TRIGGER trg_assets_priority_update
    AFTER UPDATE OF criticality, exposure, is_internet_accessible, is_crown_jewel, deleted_at,
                    impact_confidentiality, impact_integrity, impact_availability ON assets
    FOR EACH ROW
    WHEN (OLD.criticality IS DISTINCT FROM NEW.criticality
       OR OLD.exposure IS DISTINCT FROM NEW.exposure
       OR OLD.is_internet_accessible IS DISTINCT FROM NEW.is_internet_accessible
       OR OLD.is_crown_jewel IS DISTINCT FROM NEW.is_crown_jewel
       OR (OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS NULL)
       OR OLD.impact_confidentiality IS DISTINCT FROM NEW.impact_confidentiality
       OR OLD.impact_integrity IS DISTINCT FROM NEW.impact_integrity
       OR OLD.impact_availability IS DISTINCT FROM NEW.impact_availability)
    EXECUTE FUNCTION finding_priority_enqueue_asset_row();
