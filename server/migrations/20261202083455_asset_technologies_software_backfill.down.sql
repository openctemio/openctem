-- The rows the backfill added are the ones no reconciled set shows; the previous migration's down
-- removes them with the columns (gone_at included). Unlinking keeps the rows the sets show.
UPDATE asset_technologies SET product_id = NULL WHERE product_id IS NOT NULL;
UPDATE asset_software SET gone_at = NULL WHERE gone_at IS NOT NULL;
