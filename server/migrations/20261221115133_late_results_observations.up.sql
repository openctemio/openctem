-- Late results of a run that lost its lease are applied as observations
-- (docs/architecture/sensor-result-binding.md, "Late results").
--
-- command_lease_holders records which sensor held each lease epoch of an
-- organization command: one row per claim, written by a trigger on commands
-- so every claim path (claim-N, claim by id) is covered. A late report is
-- applied only when the authenticated sensor is the recorded holder of the
-- epoch it states; commands.sensor_id names the current holder only.
-- Shared jobs are not recorded: a shared sensor never sends late reports.
--
-- ingest_reports.late_command_id / late_lease_epoch are the late provenance
-- of a report accepted that way: the command and lease epoch the report was
-- made under. Such a report has no command_id, so it never binds to, settles
-- or completes the run that replaced it.
--
-- Live impact: a new table and two nullable columns without a default
-- (catalog-only). Data: the backfill inserts one row per command claimed
-- right now (acknowledged or running), so a lease lost after this deploy
-- still has its holder on record; older epochs have none and their late
-- reports stay refused, as before. Cost: one primary-key insert per claim.

CREATE TABLE IF NOT EXISTS command_lease_holders (
    command_id  uuid NOT NULL REFERENCES commands (id) ON DELETE CASCADE,
    lease_epoch integer NOT NULL CHECK (lease_epoch > 0),
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    sensor_id   uuid NOT NULL REFERENCES sensors (id) ON DELETE CASCADE,
    claimed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (command_id, lease_epoch)
);

CREATE INDEX IF NOT EXISTS idx_command_lease_holders_tenant ON command_lease_holders (tenant_id);
CREATE INDEX IF NOT EXISTS idx_command_lease_holders_sensor ON command_lease_holders (sensor_id);

COMMENT ON TABLE command_lease_holders IS
    'The sensor that held each lease epoch of an organization command (one row per claim, written by trg_command_lease_holder); a late report is applied only for the recorded holder.';

CREATE OR REPLACE FUNCTION record_command_lease_holder() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO command_lease_holders (command_id, lease_epoch, tenant_id, sensor_id)
    VALUES (NEW.id, NEW.lease_epoch, NEW.tenant_id, NEW.sensor_id)
    ON CONFLICT (command_id, lease_epoch) DO NOTHING;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_command_lease_holder ON commands;
CREATE TRIGGER trg_command_lease_holder
    AFTER UPDATE OF lease_epoch ON commands
    FOR EACH ROW
    WHEN (NEW.lease_epoch > OLD.lease_epoch AND NEW.lease_epoch > 0
          AND NEW.sensor_id IS NOT NULL AND NOT COALESCE(NEW.is_platform_job, false))
    EXECUTE FUNCTION record_command_lease_holder();

INSERT INTO command_lease_holders (command_id, lease_epoch, tenant_id, sensor_id, claimed_at)
SELECT c.id, c.lease_epoch, c.tenant_id, c.sensor_id, COALESCE(c.acknowledged_at, now())
FROM commands c
JOIN sensors s ON s.id = c.sensor_id
WHERE c.status IN ('acknowledged', 'running')
  AND c.lease_epoch > 0
  AND NOT COALESCE(c.is_platform_job, false)
ON CONFLICT (command_id, lease_epoch) DO NOTHING;

ALTER TABLE ingest_reports ADD COLUMN IF NOT EXISTS late_command_id uuid;
ALTER TABLE ingest_reports ADD COLUMN IF NOT EXISTS late_lease_epoch integer;

COMMENT ON COLUMN ingest_reports.late_command_id IS
    'The command a late report was made for (its lease was lost); NULL otherwise. Provenance only: the report has no command_id and never settles that command.';
COMMENT ON COLUMN ingest_reports.late_lease_epoch IS
    'The lease epoch a late report was made under (late_command_id); NULL otherwise.';
