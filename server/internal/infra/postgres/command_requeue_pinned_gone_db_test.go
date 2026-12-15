package postgres

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A command pinned to a sensor that was removed while it held the lease
// (the foreign key cleared sensor_id, pinned_sensor_id kept the old id) used
// to make the lease re-queue write that id back into sensor_id: the foreign
// key refused the whole statement, so no expired lease of any tenant was
// taken back, on every pass. Now that command expires (unclaimable, ended
// by the expiry pass), and the other tenant's expired lease is re-queued.
func TestRequeueExpiredLeases_PinnedSensorRemoved(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, sqlDB)()
	cmds := NewCommandRepository(&DB{DB: sqlDB})

	tenantA := seedTestTenant(ctx, t, sqlDB)
	tenantB := seedTestTenant(ctx, t, sqlDB)
	gone := seedZoneSensor(ctx, t, sqlDB, &tenantA, "gone", zoneSensorOpts{tools: []string{"nuclei"}})
	other := seedZoneSensor(ctx, t, sqlDB, &tenantB, "other", zoneSensorOpts{tools: []string{"nuclei"}})

	newRunning := func(tenant, sensor shared.ID) *command.Command {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"scanner": "nuclei", "targets": []string{uniqueTestHost()}})
		c, err := command.NewCommand(tenant, command.CommandTypeScan, command.CommandPriorityNormal, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cmds.Create(ctx, c); err != nil {
			t.Fatal(err)
		}
		if ok, err := cmds.ClaimForSensor(ctx, tenant, c.ID, sensor.String()); err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		mustExec(t, sqlDB, `UPDATE commands SET status = 'running', lease_expires_at = NOW() - interval '1 minute'
			WHERE id = $1`, c.ID.String())
		return c
	}
	pinned := newRunning(tenantA, gone)
	mustExec(t, sqlDB, `UPDATE commands SET pinned_sensor_id = sensor_id WHERE id = $1`, pinned.ID.String())
	plain := newRunning(tenantB, other)
	mustExec(t, sqlDB, `DELETE FROM sensors WHERE id = $1`, gone.String())

	got, err := cmds.RequeueExpiredLeases(ctx)
	if err != nil {
		t.Fatalf("one command pinned to a removed sensor stopped the re-queue: %v", err)
	}
	seen := map[shared.ID]bool{}
	for _, rq := range got {
		seen[rq.ID] = true
	}
	if !seen[plain.ID] || !seen[pinned.ID] {
		t.Fatalf("re-queued %v, want both commands", got)
	}

	var status, msg string
	var sensor *string
	var expired bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT status, sensor_id, COALESCE(error_message, ''),
		expires_at IS NOT NULL AND expires_at <= NOW() FROM commands WHERE id = $1`, pinned.ID.String()).
		Scan(&status, &sensor, &msg, &expired); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || sensor != nil || !expired || msg != command.PinnedSensorGoneMessage {
		t.Fatalf("pinned command: status %s sensor %v expired %v msg %q", status, sensor, expired, msg)
	}
	// Nobody may claim it: it was addressed to the removed sensor only.
	another := seedZoneSensor(ctx, t, sqlDB, &tenantA, "another", zoneSensorOpts{tools: []string{"nuclei"}})
	if ok, err := cmds.ClaimForSensor(ctx, tenantA, pinned.ID, another.String()); err != nil || ok {
		t.Fatalf("another sensor claimed a command addressed to the removed one: %v %v", ok, err)
	}
	// The expiry pass ends it (and tells its run).
	exp, err := cmds.FindExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range exp {
		found = found || c.ID == pinned.ID
	}
	if !found {
		t.Fatal("the expiry pass does not see the command")
	}
}
