-- Rows change in a function body (runs when called) or a DO block that batches.
CREATE OR REPLACE FUNCTION touch_asset() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    UPDATE assets SET updated_at = now() WHERE id = NEW.asset_id;
    RETURN NEW;
END $fn$;
DO $$
DECLARE n int;
BEGIN
    LOOP
        UPDATE findings SET sla_status = 'x' WHERE id IN (SELECT id FROM findings WHERE sla_status IS NULL LIMIT 5000);
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;
END $$;
INSERT INTO settings (k, v) VALUES ('a', 'b') ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v;
-- lock-ok(dml): one seed row of the modules table, keyed by its primary key
UPDATE modules SET is_active = false WHERE id = 'retired';
