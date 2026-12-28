-- scope_sensor_choices: the sensor a person chose for the private range of a
-- scope entry that still waits for approval (docs/specs/private-range-sensor.md).
-- The last approval applies the choice to the scan zones and removes the row;
-- a rejection removes it. An entry in effect has no row here: which sensor
-- reaches it is read from the zones.
--
-- Live impact: a new, empty table; no backfill.
CREATE TABLE IF NOT EXISTS scope_sensor_choices (
    tenant_id  UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    target_id  UUID        NOT NULL,
    sensor_id  UUID        NOT NULL,
    chosen_by  UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, target_id),
    CONSTRAINT fk_scope_sensor_choices_target FOREIGN KEY (tenant_id, target_id)
        REFERENCES scope_targets (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_scope_sensor_choices_sensor FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES sensors (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scope_sensor_choices_sensor ON scope_sensor_choices (tenant_id, sensor_id);
CREATE INDEX IF NOT EXISTS idx_scope_sensor_choices_chosen_by ON scope_sensor_choices (chosen_by);

DROP POLICY IF EXISTS scope_sensor_choices_tenant_isolation ON scope_sensor_choices;
CREATE POLICY scope_sensor_choices_tenant_isolation ON scope_sensor_choices USING (
    tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid
    OR current_setting('app.is_platform_admin', true) = 'true');

COMMENT ON TABLE scope_sensor_choices IS
    'The sensor chosen for the private range of a scope entry that waits for approval.';
