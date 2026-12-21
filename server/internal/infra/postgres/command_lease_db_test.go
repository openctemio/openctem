package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Command leases (RFC-035 D6). Requires DATABASE_URL (CI applies every
// migration first).

func newLeaseTestCommand(ctx context.Context, t *testing.T, cmds *CommandRepository, tenant shared.ID) shared.ID {
	t.Helper()
	// A host of its own: commands on one host are held back while one runs.
	raw, _ := json.Marshal(map[string]any{"scanner": "nuclei", "target": uniqueTestHost()})
	cmd, err := command.NewCommand(tenant, command.CommandTypeScan, command.CommandPriorityNormal, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmds.Create(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	return cmd.ID
}

func expireLease(ctx context.Context, t *testing.T, db *sql.DB, id shared.ID) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `UPDATE commands SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
}

func requeuedIDs(rq []command.RequeuedCommand) map[string]command.RequeuedCommand {
	out := map[string]command.RequeuedCommand{}
	for _, r := range rq {
		out[r.ID.String()] = r
	}
	return out
}

// A claim starts a lease epoch and a lease; a heartbeat that lists the
// command renews it, and a lease nobody renews puts the command back in the
// queue, unpinned, with one more dispatch attempt.
func TestCommandLease_ClaimRenewRequeue(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, sqlDB)()
	db := &DB{DB: sqlDB}
	cmds := NewCommandRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	a := seedZoneSensor(ctx, t, sqlDB, &tenant, "a", zoneSensorOpts{tools: []string{"nuclei"}})

	kept := newLeaseTestCommand(ctx, t, cmds, tenant)
	lost := newLeaseTestCommand(ctx, t, cmds, tenant)
	for _, id := range []shared.ID{kept, lost} {
		ok, err := cmds.ClaimForSensor(ctx, tenant, id, a.String())
		if err != nil || !ok {
			t.Fatalf("claim %s: %v %v", id, ok, err)
		}
		got, err := cmds.GetByTenantAndID(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.LeaseEpoch != 1 || got.LeaseExpiresAt == nil || time.Until(*got.LeaseExpiresAt) < 2*time.Minute {
			t.Fatalf("after the claim: epoch %d, lease %v", got.LeaseEpoch, got.LeaseExpiresAt)
		}
	}

	// Both leases run out; the heartbeat lists only "kept": it is renewed.
	expireLease(ctx, t, sqlDB, kept)
	expireLease(ctx, t, sqlDB, lost)
	if n, err := cmds.RenewLeases(ctx, tenant, a, []string{kept.String()}, false, 30*time.Second); err != nil || n != 1 {
		t.Fatalf("renew: %d %v", n, err)
	}
	rq, err := cmds.RequeueExpiredLeases(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := requeuedIDs(rq)
	if _, ok := got[kept.String()]; ok {
		t.Fatal("a renewed lease was re-queued")
	}
	r, ok := got[lost.String()]
	if !ok || r.Epoch != 1 || r.SensorID == nil || *r.SensorID != a {
		t.Fatalf("expired lease not re-queued with its holder: %+v", r)
	}
	c, err := cmds.GetByTenantAndID(ctx, tenant, lost)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != command.CommandStatusPending || c.SensorID != nil || c.LeaseExpiresAt != nil ||
		c.DispatchAttempts != 1 || c.ErrorMessage != command.LeaseExpiredMessage {
		t.Fatalf("re-queued command: status %s sensor %v lease %v attempts %d msg %q",
			c.Status, c.SensorID, c.LeaseExpiresAt, c.DispatchAttempts, c.ErrorMessage)
	}

	// A sensor that does not report what it holds renews only what it
	// runs: a claimed command it never started is not renewed (its lease is
	// its start deadline).
	expireLease(ctx, t, sqlDB, kept)
	if n, err := cmds.RenewLeases(ctx, tenant, a, nil, true, 30*time.Second); err != nil || n != 0 {
		t.Fatalf("renew all renewed a claimed command that never started: %d %v", n, err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE commands SET status = 'running', started_at = NOW() WHERE id = $1`, kept.String()); err != nil {
		t.Fatal(err)
	}
	if n, err := cmds.RenewLeases(ctx, tenant, a, nil, true, 30*time.Second); err != nil || n != 1 {
		t.Fatalf("renew all: %d %v", n, err)
	}
	if rq, err := cmds.RequeueExpiredLeases(ctx); err != nil || requeuedIDs(rq)[kept.String()].ID == kept {
		t.Fatalf("a wholesale-renewed lease was re-queued: %v", err)
	}
}

// After a platform gap the leases that ran out while the platform was away
// get one more lease: same holder, same epoch, no dispatch attempt. A lease
// that ran out longer ago than the bound, and a command nobody holds, are
// left alone, so the usual re-queue still takes them.
func TestCommandLease_ExtendAfterPlatformGap(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, sqlDB)()
	db := &DB{DB: sqlDB}
	cmds := NewCommandRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	a := seedZoneSensor(ctx, t, sqlDB, &tenant, "a", zoneSensorOpts{tools: []string{"nuclei"}})
	b := seedZoneSensor(ctx, t, sqlDB, &other, "b", zoneSensorOpts{tools: []string{"nuclei"}})

	recent := newLeaseTestCommand(ctx, t, cmds, tenant)
	old := newLeaseTestCommand(ctx, t, cmds, tenant)
	theirs := newLeaseTestCommand(ctx, t, cmds, other)
	pending := newLeaseTestCommand(ctx, t, cmds, tenant)
	for _, c := range []struct {
		tenant, id shared.ID
		sensor     shared.ID
	}{{tenant, recent, a}, {tenant, old, a}, {other, theirs, b}} {
		if ok, err := cmds.ClaimForSensor(ctx, c.tenant, c.id, c.sensor.String()); err != nil || !ok {
			t.Fatalf("claim %s: %v %v", c.id, ok, err)
		}
	}
	expireLease(ctx, t, sqlDB, recent)
	expireLease(ctx, t, sqlDB, theirs)
	if _, err := sqlDB.ExecContext(ctx, `UPDATE commands SET lease_expires_at = NOW() - interval '2 hours' WHERE id = $1`, old.String()); err != nil {
		t.Fatal(err)
	}

	n, err := cmds.ExtendExpiredLeases(ctx, command.MaxPlatformGapExtension)
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Fatalf("extended %d leases, want at least the two that ran out during the gap", n)
	}
	for _, c := range []struct{ tenant, id shared.ID }{{tenant, recent}, {other, theirs}} {
		got, err := cmds.GetByTenantAndID(ctx, c.tenant, c.id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != command.CommandStatusAcknowledged || got.SensorID == nil || got.LeaseEpoch != 1 ||
			got.DispatchAttempts != 0 || got.LeaseExpiresAt == nil || time.Until(*got.LeaseExpiresAt) < 2*time.Minute {
			t.Fatalf("extended command: status %s sensor %v epoch %d attempts %d lease %v",
				got.Status, got.SensorID, got.LeaseEpoch, got.DispatchAttempts, got.LeaseExpiresAt)
		}
	}
	got, err := cmds.GetByTenantAndID(ctx, tenant, old)
	if err != nil {
		t.Fatal(err)
	}
	if got.LeaseExpiresAt == nil || time.Until(*got.LeaseExpiresAt) > -time.Hour {
		t.Fatalf("a lease that ran out two hours ago was extended: %v", got.LeaseExpiresAt)
	}
	if p, err := cmds.GetByTenantAndID(ctx, tenant, pending); err != nil || p.LeaseExpiresAt != nil || p.Status != command.CommandStatusPending {
		t.Fatalf("a pending command got a lease: %+v %v", p, err)
	}
	rq, err := cmds.RequeueExpiredLeases(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ids := requeuedIDs(rq)
	if _, ok := ids[old.String()]; !ok {
		t.Fatal("the lease that ran out long before the gap was not re-queued")
	}
	if _, ok := ids[recent.String()]; ok {
		t.Fatal("an extended lease was re-queued")
	}
	if n, err := cmds.ExtendExpiredLeases(ctx, 0); err != nil || n != 0 {
		t.Fatalf("a zero bound extended %d leases: %v", n, err)
	}
}

// A heartbeat renews a lease only once less than LeaseRenewBefore is left:
// a fresh lease is not written on every beat, one past the threshold is.
func TestCommandLease_RenewOnlyBelowThreshold(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, sqlDB)()
	db := &DB{DB: sqlDB}
	cmds := NewCommandRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	a := seedZoneSensor(ctx, t, sqlDB, &tenant, "a", zoneSensorOpts{tools: []string{"nuclei"}})
	id := newLeaseTestCommand(ctx, t, cmds, tenant)
	if ok, err := cmds.ClaimForSensor(ctx, tenant, id, a.String()); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	busy := 5 * time.Second // threshold: max(3 min / 2, 2 × 5 s + 10 s) = 90 s

	// Just claimed: almost the whole lease left, nothing is written.
	if n, err := cmds.RenewLeases(ctx, tenant, a, []string{id.String()}, false, busy); err != nil || n != 0 {
		t.Fatalf("a fresh lease was renewed: %d %v", n, err)
	}
	if n, err := cmds.RenewLeases(ctx, tenant, a, nil, true, busy); err != nil || n != 0 {
		t.Fatalf("a fresh lease was renewed (all): %d %v", n, err)
	}

	// Less than the threshold left: renewed to a full lease.
	if _, err := sqlDB.ExecContext(ctx, `UPDATE commands SET lease_expires_at = NOW() + interval '80 seconds' WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
	if n, err := cmds.RenewLeases(ctx, tenant, a, []string{id.String()}, false, busy); err != nil || n != 1 {
		t.Fatalf("a lease below the threshold was not renewed: %d %v", n, err)
	}
	got, err := cmds.GetByTenantAndID(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.LeaseExpiresAt == nil || time.Until(*got.LeaseExpiresAt) < 2*time.Minute {
		t.Fatalf("renewed lease: %v", got.LeaseExpiresAt)
	}

	// Another tenant's sensor id never renews it, whatever is left.
	other := seedTestTenant(ctx, t, sqlDB)
	if _, err := sqlDB.ExecContext(ctx, `UPDATE commands SET lease_expires_at = NOW() + interval '5 seconds' WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
	if n, err := cmds.RenewLeases(ctx, other, a, []string{id.String()}, false, busy); err != nil || n != 0 {
		t.Fatalf("a lease was renewed under another tenant: %d %v", n, err)
	}
}

// No duplicate completion: the sensor whose lease ran out cannot start,
// complete or fail the command once it was re-queued, whether it is still
// pending or already claimed by another sensor; the new holder completes it.
func TestCommandLease_NoCompletionAfterRequeue(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, sqlDB)()
	db := &DB{DB: sqlDB}
	cmds := NewCommandRepository(db)
	svc := commandapp.NewService(cmds, logger.NewNop())
	tenant := seedTestTenant(ctx, t, sqlDB)
	a := seedZoneSensor(ctx, t, sqlDB, &tenant, "a", zoneSensorOpts{tools: []string{"nuclei"}})
	b := seedZoneSensor(ctx, t, sqlDB, &tenant, "b", zoneSensorOpts{tools: []string{"nuclei"}})
	id := newLeaseTestCommand(ctx, t, cmds, tenant)
	in := func(s shared.ID) commandapp.TransitionInput {
		return commandapp.TransitionInput{TenantID: tenant.String(), SensorID: s.String(), CommandID: id.String()}
	}

	// A claims and starts it, then goes silent.
	for _, tr := range []commandapp.Transition{commandapp.TransitionClaim, commandapp.TransitionStart} {
		if _, err := svc.Transition(ctx, tr, in(a)); err != nil {
			t.Fatalf("A %s: %v", tr, err)
		}
	}
	stale, err := cmds.GetByTenantAndID(ctx, tenant, id) // what A's late completion read
	if err != nil {
		t.Fatal(err)
	}
	staleFence := command.Fence{SensorID: a.String(), Status: stale.Status, Epoch: stale.LeaseEpoch}
	expireLease(ctx, t, sqlDB, id)
	if rq, err := cmds.RequeueExpiredLeases(ctx); err != nil || len(requeuedIDs(rq)) == 0 {
		t.Fatalf("re-queue: %v", err)
	}

	// Re-queued, not yet claimed: A's completion is refused...
	aDone := commandapp.TransitionInput{TenantID: tenant.String(), SensorID: a.String(), CommandID: id.String(), Result: json.RawMessage(`{"by":"A"}`)}
	if _, err := svc.Transition(ctx, commandapp.TransitionComplete, aDone); err == nil {
		t.Fatal("A completed a command it no longer holds")
	}
	// ...and so is a completion that read the command before the re-queue
	// (the race the guarded write closes).
	stale.Complete(json.RawMessage(`{"by":"A"}`))
	if ok, err := cmds.FencedUpdate(ctx, stale, staleFence); err != nil || ok {
		t.Fatalf("stale completion applied: %v %v", ok, err)
	}

	// B claims it (epoch 2) and starts it; A is still refused, under its
	// stale epoch too.
	for _, tr := range []commandapp.Transition{commandapp.TransitionClaim, commandapp.TransitionStart} {
		if _, err := svc.Transition(ctx, tr, in(b)); err != nil {
			t.Fatalf("B %s: %v", tr, err)
		}
	}
	if _, err := svc.Transition(ctx, commandapp.TransitionComplete, aDone); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("A completing B's command: %v, want not found", err)
	}
	if ok, err := cmds.FencedUpdate(ctx, stale, staleFence); err != nil || ok {
		t.Fatalf("stale completion applied over B's claim: %v %v", ok, err)
	}
	// B says it holds epoch 1 (it does not): refused.
	one := 1
	bWrong := commandapp.TransitionInput{TenantID: tenant.String(), SensorID: b.String(), CommandID: id.String(),
		Result: json.RawMessage(`{"by":"B"}`), LeaseEpoch: &one}
	if _, err := svc.Transition(ctx, commandapp.TransitionComplete, bWrong); err == nil {
		t.Fatal("a completion under an old lease epoch was applied")
	}
	two := 2
	bDone := bWrong
	bDone.LeaseEpoch = &two
	res, err := svc.Transition(ctx, commandapp.TransitionComplete, bDone)
	if err != nil {
		t.Fatalf("B complete: %v", err)
	}
	if res.Command.Status != command.CommandStatusCompleted || res.Command.LeaseEpoch != 2 {
		t.Fatalf("B's completion: %+v", res.Command)
	}
	final, err := cmds.GetByTenantAndID(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]string
	_ = json.Unmarshal(final.Result, &result)
	if final.Status != command.CommandStatusCompleted || final.SensorID == nil || *final.SensorID != b ||
		result["by"] != "B" || final.LeaseExpiresAt != nil {
		t.Fatalf("final: status %s sensor %v result %s lease %v", final.Status, final.SensorID, final.Result, final.LeaseExpiresAt)
	}
	// Completed: nothing re-queues it, whatever its lease.
	if rq, err := cmds.RequeueExpiredLeases(ctx); err != nil || requeuedIDs(rq)[id.String()].ID == id {
		t.Fatalf("a completed command was re-queued: %v", err)
	}
}

// A lease that expires puts an unpinned command back for every eligible
// sensor, and a command addressed to one sensor on purpose back for that
// sensor only: sensor_id doubles as the holder, so the pin is recorded at
// the claim.
func TestCommandLease_RequeueKeepsAddressedPin(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, sqlDB)()
	db := &DB{DB: sqlDB}
	cmds := NewCommandRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	a := seedZoneSensor(ctx, t, sqlDB, &tenant, "a", zoneSensorOpts{tools: []string{"nuclei"}})
	b := seedZoneSensor(ctx, t, sqlDB, &tenant, "b", zoneSensorOpts{tools: []string{"nuclei"}})

	unpinned := newLeaseTestCommand(ctx, t, cmds, tenant)
	raw, _ := json.Marshal(map[string]any{"scanner": "nuclei", "target": uniqueTestHost()})
	addr, err := command.NewCommand(tenant, command.CommandTypeScan, command.CommandPriorityNormal, raw)
	if err != nil {
		t.Fatal(err)
	}
	addr.SetSensorID(a)
	if err := cmds.Create(ctx, addr); err != nil {
		t.Fatal(err)
	}
	for _, id := range []shared.ID{unpinned, addr.ID} {
		if ok, err := cmds.ClaimForSensor(ctx, tenant, id, a.String()); err != nil || !ok {
			t.Fatalf("claim %s: %v %v", id, ok, err)
		}
		expireLease(ctx, t, sqlDB, id)
	}
	if _, err := cmds.RequeueExpiredLeases(ctx); err != nil {
		t.Fatal(err)
	}

	got, err := cmds.GetByTenantAndID(ctx, tenant, unpinned)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != command.CommandStatusPending || got.SensorID != nil {
		t.Fatalf("unpinned command: status %s sensor %v", got.Status, got.SensorID)
	}
	got, err = cmds.GetByTenantAndID(ctx, tenant, addr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != command.CommandStatusPending || got.SensorID == nil || *got.SensorID != a {
		t.Fatalf("addressed command: status %s sensor %v", got.Status, got.SensorID)
	}

	// Another sensor claims the unpinned command, never the addressed one.
	if ok, err := cmds.ClaimForSensor(ctx, tenant, addr.ID, b.String()); err != nil || ok {
		t.Fatalf("another sensor claimed an addressed command: %v %v", ok, err)
	}
	if ok, err := cmds.ClaimForSensor(ctx, tenant, unpinned, b.String()); err != nil || !ok {
		t.Fatalf("unpinned command not claimable by another sensor: %v %v", ok, err)
	}
	if ok, err := cmds.ClaimForSensor(ctx, tenant, addr.ID, a.String()); err != nil || !ok {
		t.Fatalf("addressed command not claimable by its sensor: %v %v", ok, err)
	}
}
