package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A refused routed job is re-queued to another eligible sensor and never
// offered to the refuser again; when no sensor can take it now it waits for
// one (bounded by commandapp.RefusalWait), and it fails after 3 refusals or
// when the wait ends (research/25 §3.6, D8). A sensor whose local policy
// changes may claim what it refused again. Against the real SQL, as the
// app role.

type refusalFixture struct {
	t       *testing.T
	ctx     context.Context
	tenant  shared.ID
	zone    shared.ID
	cmds    *CommandRepository
	sensors *SensorRepository
	svc     *commandapp.Service
}

func newRefusalFixture(t *testing.T, sensorCount int) (*refusalFixture, []shared.ID) {
	t.Helper()
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	pg := &DB{DB: sqlDB}
	f := &refusalFixture{t: t, ctx: ctx, cmds: NewCommandRepository(pg), sensors: NewSensorRepository(pg)}
	f.tenant = seedTestTenant(ctx, t, sqlDB)
	zones := NewScanZoneRepository(pg)
	z := newTestZone(t, f.tenant, "dmz", false, "10.60.0.0/16")
	if err := zones.Create(ctx, z); err != nil {
		t.Fatal(err)
	}
	f.zone = z.ID
	ids := make([]shared.ID, sensorCount)
	for i := range ids {
		ids[i] = seedZoneSensor(ctx, t, sqlDB, &f.tenant, "s", zoneSensorOpts{tools: []string{"nuclei"}})
		if err := zones.AssignSensor(ctx, f.tenant, z.ID, ids[i], nil); err != nil {
			t.Fatal(err)
		}
	}
	f.svc = commandapp.NewService(f.cmds, logger.NewNop(), commandapp.WithSensorLookup(f.sensors))
	return f, ids
}

// routedJob creates a zone scan command of a scan run (routed work).
func (f *refusalFixture) routedJob(routed bool) shared.ID {
	payload := map[string]any{"scanner": "nuclei", "targets": []string{"10.60.0.5"}}
	if routed {
		payload["scan_run_id"] = shared.NewID().String()
	}
	return createPayloadCommand(f.ctx, f.t, f.cmds, f.tenant, &f.zone, payload)
}

func (f *refusalFixture) claim(sensorID shared.ID) map[shared.ID]bool {
	f.t.Helper()
	got, err := f.svc.Claim(f.ctx, commandapp.ClaimInput{TenantID: f.tenant.String(), SensorID: sensorID.String(), Limit: 10, MaxJobs: 5})
	if err != nil {
		f.t.Fatalf("claim: %v", err)
	}
	out := map[shared.ID]bool{}
	for _, c := range got {
		out[c.ID] = true
	}
	return out
}

func (f *refusalFixture) refuse(sensorID, cmdID shared.ID, ref *sensor.DispatchRefusal, msg string) *command.Command {
	f.t.Helper()
	out, err := f.svc.Fail(f.ctx, commandapp.FailInput{TenantID: f.tenant.String(), SensorID: sensorID.String(),
		CommandID: cmdID.String(), ErrorMessage: msg, Refusal: ref})
	if err != nil {
		f.t.Fatalf("fail: %v", err)
	}
	return out
}

func TestRefusal_RequeuedToAnotherSensorThenFails(t *testing.T) {
	f, ids := newRefusalFixture(t, 2)
	a, b := ids[0], ids[1]
	job := f.routedJob(true)

	if !f.claim(a)[job] {
		t.Fatal("sensor A did not claim the job")
	}
	// A refuses with a structured refusal (v2).
	out := f.refuse(a, job, &sensor.DispatchRefusal{Layer: "local", Rule: "tools.allow", Detail: "nuclei is not allowed"}, "refused")
	if out.Status != command.CommandStatusPending || out.SensorID != nil {
		t.Fatalf("after A refused: status %s sensor %v, want pending and unpinned", out.Status, out.SensorID)
	}
	if out.ScanZoneID == nil || *out.ScanZoneID != f.zone {
		t.Fatal("the re-queue dropped the zone")
	}
	// A never sees it again; B claims it.
	if f.claim(a)[job] {
		t.Fatal("the refusing sensor claimed the job again")
	}
	if _, err := f.svc.Acknowledge(f.ctx, f.tenant.String(), a.String(), job.String()); err == nil {
		t.Fatal("the refusing sensor claimed the job by id")
	}
	if !f.claim(b)[job] {
		t.Fatal("sensor B did not get the re-queued job")
	}
	// B refuses with the text-only form of an older SDK (T-P0f): nobody is
	// left, so the job waits for an eligible sensor instead of failing.
	before := time.Now()
	out = f.refuse(b, job, nil, "refused by local policy: allow_interactsh: callbacks are off")
	if out.Status != command.CommandStatusPending || out.SensorID != nil {
		t.Fatalf("after B refused: %s, want pending (waiting for an eligible sensor)", out.Status)
	}
	if !strings.HasPrefix(out.ErrorMessage, "waiting for an eligible sensor") {
		t.Fatalf("waiting reason %q", out.ErrorMessage)
	}
	if out.ExpiresAt == nil || out.ExpiresAt.After(before.Add(commandapp.RefusalWait+time.Minute)) {
		t.Fatalf("expiry %v not brought forward to the refusal wait", out.ExpiresAt)
	}
	if f.claim(a)[job] || f.claim(b)[job] {
		t.Fatal("a refusing sensor claimed the waiting job")
	}
	recs, err := f.cmds.CommandRefusals(f.ctx, f.tenant, job)
	if err != nil || len(recs) != 2 || recs[0].SensorID != a.String() || recs[1].Rule != "allow_interactsh" {
		t.Fatalf("recorded refusals %+v err %v", recs, err)
	}
	if recs[0].SensorName == "" {
		t.Fatal("the refusal does not record the sensor's name")
	}
	reason := commandapp.RefusalFailureReason(out.Payload, recs, false)
	for _, want := range []string{sensor.LocalPolicyRefusalPrefix + "allow_interactsh", "tools.allow", "10.60.0.5", "sensor-policy.yaml", recs[0].SensorName} {
		if !strings.Contains(reason, want) {
			t.Fatalf("failure reason %q lacks %q", reason, want)
		}
	}
}

// A sensor whose reported local policy changes is offered what it refused
// again; another tenant's id lifts nothing; the refusals still count, so
// the job cannot circle forever.
func TestRefusal_PolicyChangeOffersTheJobAgain(t *testing.T) {
	f, ids := newRefusalFixture(t, 1)
	a := ids[0]
	job := f.routedJob(true)
	if !f.claim(a)[job] {
		t.Fatal("not claimed")
	}
	if out := f.refuse(a, job, &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow", Detail: "outside"}, ""); out.Status != command.CommandStatusPending {
		t.Fatalf("only sensor refused: %s, want pending (waiting)", out.Status)
	}
	if f.claim(a)[job] {
		t.Fatal("the refuser claimed the job before its policy changed")
	}
	other := seedTestTenant(f.ctx, t, openSensorDB(t))
	if n, err := f.cmds.ForgetRefusalsOf(f.ctx, other, a, "sha256:p1"); err != nil || n != 0 {
		t.Fatalf("another tenant lifted %d exclusions (err %v)", n, err)
	}
	if n, err := f.cmds.ForgetRefusalsOf(f.ctx, f.tenant, a, "sha256:p1"); err != nil || n != 1 {
		t.Fatalf("ForgetRefusalsOf = %d, %v; want 1", n, err)
	}
	if !f.claim(a)[job] {
		t.Fatal("the sensor was not offered the job after its policy changed")
	}
	f.refuse(a, job, &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow"}, "")
	if _, err := f.cmds.ForgetRefusalsOf(f.ctx, f.tenant, a, "sha256:p1"); err != nil {
		t.Fatal(err)
	}
	if !f.claim(a)[job] {
		t.Fatal("not offered after the second policy change")
	}
	if out := f.refuse(a, job, &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow"}, ""); out.Status != command.CommandStatusFailed {
		t.Fatalf("third refusal: %s, want failed", out.Status)
	}
}

// A scope refusal (the sensor did not accept the platform's signed scope)
// and a built-in deny-list refusal fail at once: neither is handed to the
// next sensor.
func TestRefusal_ScopeAndBuiltinFailClosed(t *testing.T) {
	for _, layer := range []string{sensor.RefusalLayerScope, sensor.RefusalLayerBuiltin} {
		f, ids := newRefusalFixture(t, 2)
		job := f.routedJob(true)
		if !f.claim(ids[0])[job] {
			t.Fatal("not claimed")
		}
		out := f.refuse(ids[0], job, &sensor.DispatchRefusal{Layer: layer, Rule: "targets"}, "")
		if out.Status != command.CommandStatusFailed {
			t.Fatalf("%s refusal: %s, want failed without a re-queue", layer, out.Status)
		}
		if f.claim(ids[1])[job] {
			t.Fatalf("%s refusal: the job was offered to another sensor", layer)
		}
	}
}

// The incident: a sensor whose local policy allows no target is never
// offered routed work with targets, while a sensor without an allow list
// (it follows the platform's scope) is.
func TestPlacement_EmptyAllowListIsNotOffered(t *testing.T) {
	f, ids := newRefusalFixture(t, 2)
	empty, open := ids[0], ids[1]
	if ok, err := f.sensors.UpdateLocalPolicy(f.ctx, &f.tenant, empty, &sensor.LocalPolicyReport{State: sensor.LocalPolicyEnforced,
		Summary: &sensor.LocalPolicySummary{TargetsAllow: 0, AllowPrivate: true}}); err != nil || !ok {
		t.Fatalf("UpdateLocalPolicy: %v %v", ok, err)
	}
	if ok, err := f.sensors.UpdateLocalPolicy(f.ctx, &f.tenant, open, &sensor.LocalPolicyReport{State: sensor.LocalPolicyEnforced,
		Summary: &sensor.LocalPolicySummary{TargetsAllow: -1, AllowPrivate: true}}); err != nil || !ok {
		t.Fatalf("UpdateLocalPolicy: %v %v", ok, err)
	}
	job := f.routedJob(true)
	if f.claim(empty)[job] {
		t.Fatal("a sensor whose local policy allows nothing was offered the job")
	}
	if _, err := f.svc.Acknowledge(f.ctx, f.tenant.String(), empty.String(), job.String()); err == nil {
		t.Fatal("a sensor whose local policy allows nothing claimed the job by id")
	}
	if !f.claim(open)[job] {
		t.Fatal("the sensor that follows the platform's scope did not get the job")
	}
}

func TestRefusal_FailsAfterThreeRefusals(t *testing.T) {
	f, ids := newRefusalFixture(t, 4)
	job := f.routedJob(true)
	ref := &sensor.DispatchRefusal{Layer: "local", Rule: "ports.allow"}
	var out *command.Command
	for i := range 3 {
		if !f.claim(ids[i])[job] {
			t.Fatalf("sensor %d did not claim the job", i)
		}
		out = f.refuse(ids[i], job, ref, "")
	}
	if out.Status != command.CommandStatusFailed {
		t.Fatalf("after 3 refusals: %s, want failed (a 4th sensor exists but the cap is 3)", out.Status)
	}
	if f.claim(ids[3])[job] {
		t.Fatal("a failed job was offered again")
	}
}

// Only routed scan work moves: a command a person addressed (no scan workflow
// run) fails at once, as before.
func TestRefusal_UnroutedCommandFails(t *testing.T) {
	f, ids := newRefusalFixture(t, 2)
	job := f.routedJob(false)
	if !f.claim(ids[0])[job] {
		t.Fatal("not claimed")
	}
	if out := f.refuse(ids[0], job, &sensor.DispatchRefusal{Layer: "local", Rule: "checks.allow"}, ""); out.Status != command.CommandStatusFailed {
		t.Fatalf("unrouted refused command: %s, want failed", out.Status)
	}
}

// The other sensor's own report refuses it too: nothing can take it now,
// so it waits for one. Another tenant's sensor never counts and never
// claims it.
func TestRefusal_NoOtherSensorAcceptsWaits(t *testing.T) {
	f, ids := newRefusalFixture(t, 2)
	if ok, err := f.sensors.UpdateLocalPolicy(f.ctx, &f.tenant, ids[1], &sensor.LocalPolicyReport{State: sensor.LocalPolicyEnforced,
		Summary: &sensor.LocalPolicySummary{TargetsAllow: -1, AllowPrivate: true, Tools: []string{"httpx"}}}); err != nil || !ok {
		t.Fatalf("UpdateLocalPolicy: %v %v", ok, err)
	}
	other := seedTestTenant(f.ctx, t, openSensorDB(t))
	foreign := seedZoneSensor(f.ctx, t, openSensorDB(t), &other, "foreign", zoneSensorOpts{tools: []string{"nuclei"}})

	job := f.routedJob(true)
	if !f.claim(ids[0])[job] {
		t.Fatal("not claimed")
	}
	out := f.refuse(ids[0], job, &sensor.DispatchRefusal{Layer: "local", Rule: "allow_private"}, "")
	if out.Status != command.CommandStatusPending || !strings.HasPrefix(out.ErrorMessage, "waiting for an eligible sensor") {
		t.Fatalf("status %s reason %q, want pending, waiting for an eligible sensor", out.Status, out.ErrorMessage)
	}
	got, err := f.svc.Claim(f.ctx, commandapp.ClaimInput{TenantID: other.String(), SensorID: foreign.String(), Limit: 10, MaxJobs: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if c.ID == job {
			t.Fatal("another tenant's sensor claimed the waiting job")
		}
	}
	if f.claim(ids[1])[job] {
		t.Fatal("a sensor whose reported policy refuses the job was offered it")
	}
}

// A shared sensor's refusal of a shared job: the job goes to another shared
// sensor the shared gate admits (the organization's own sensors never take
// a shared job, so they never count as candidates); with no shared sensor
// left it waits, even though an organization sensor is online. The reason
// never names or identifies a shared sensor, and another organization
// never sees the job.
func TestRefusal_SharedJobGoesToAnotherSharedSensor(t *testing.T) {
	f, ids := newRefusalFixture(t, 1)
	org := ids[0]
	db := openSensorDB(t)
	tool := uniqueTool()
	a := seedSharedSensor(f.ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	b := seedSharedSensor(f.ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	if _, err := db.ExecContext(f.ctx, `UPDATE sensors SET health = 'online', last_seen_at = NOW()
		WHERE id = ANY($1::uuid[])`, pq.Array([]string{a.String(), b.String()})); err != nil {
		t.Fatal(err)
	}
	job := seedSharedJob(f.ctx, t, db, f.tenant, sharedJobSeed{tool: tool, platform: true,
		extra: `"scan_run_id":"` + shared.NewID().String() + `","targets":["198.51.100.7"]`})

	if got, err := f.cmds.ClaimManyShared(f.ctx, a, nil, []shared.ID{job}, nil); err != nil || len(got) != 1 {
		t.Fatalf("shared sensor A did not claim the job: %v %v", got, err)
	}
	out := f.refuse(a, job, &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow", Detail: "outside"}, "")
	if out.Status != command.CommandStatusPending || !strings.HasPrefix(out.ErrorMessage, "re-queued") {
		t.Fatalf("after A refused: %s %q, want re-queued to the other shared sensor", out.Status, out.ErrorMessage)
	}
	if got := offered(f.ctx, t, f.cmds, a, nil, job); len(got) != 0 {
		t.Fatal("the refusing shared sensor is offered the job again")
	}
	if got := offered(f.ctx, t, f.cmds, b, nil, job); len(got) != 1 {
		t.Fatal("the other shared sensor is not offered the re-queued job")
	}
	if f.claim(org)[job] {
		t.Fatal("an organization sensor claimed a shared job")
	}

	if got, err := f.cmds.ClaimManyShared(f.ctx, b, nil, []shared.ID{job}, nil); err != nil || len(got) != 1 {
		t.Fatalf("shared sensor B did not claim the job: %v %v", got, err)
	}
	out = f.refuse(b, job, &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow"}, "")
	if out.Status != command.CommandStatusPending || !strings.HasPrefix(out.ErrorMessage, "waiting for an eligible sensor") {
		t.Fatalf("after B refused: %s %q, want waiting (no shared sensor left; org sensors do not count)", out.Status, out.ErrorMessage)
	}
	recs, err := f.cmds.CommandRefusals(f.ctx, f.tenant, job)
	if err != nil || len(recs) != 2 {
		t.Fatalf("refusals %+v %v", recs, err)
	}
	for _, r := range recs {
		if r.SensorName != "" {
			t.Fatalf("a shared sensor's name was recorded on the organization's job: %+v", r)
		}
	}
	reason := commandapp.RefusalFailureReason(out.Payload, recs, true)
	if strings.Contains(reason, a.String()[:8]) || strings.Contains(reason, b.String()[:8]) {
		t.Fatalf("reason %q identifies a shared sensor", reason)
	}

	// Another organization never reads the job's refusals or the job.
	other := seedTestTenant(f.ctx, t, db)
	if _, err := f.cmds.CommandRefusals(f.ctx, other, job); err == nil {
		t.Fatal("another organization read the shared job's refusals")
	}
	if c, err := f.cmds.RequeueCandidates(f.ctx, other, job, nil); err != nil || len(c) != 0 {
		t.Fatalf("another organization got re-queue candidates for the job: %d %v", len(c), err)
	}
}

// A sensor reports its local policy; a policy report that flips between two
// values must not hand the same job back to the sensor at every flip: the
// sensor refused it under each of those policies already and would refuse it
// again (the loop of "picked up, started, refused" cycles of one sensor).
// A policy it has not refused under yet still offers the job again.
func TestRefusal_PolicyFlipDoesNotHandTheJobBack(t *testing.T) {
	f, ids := newRefusalFixture(t, 1)
	a := ids[0]
	report := func(digest string) {
		t.Helper()
		if _, err := f.sensors.UpdateLocalPolicy(f.ctx, &f.tenant, a, &sensor.LocalPolicyReport{State: sensor.LocalPolicyEnforced, Digest: digest}); err != nil {
			t.Fatal(err)
		}
	}
	job := f.routedJob(true)
	ref := &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow", Detail: "outside"}

	report("sha256:p1")
	if !f.claim(a)[job] {
		t.Fatal("not claimed")
	}
	f.refuse(a, job, ref, "")
	recs, err := f.cmds.CommandRefusals(f.ctx, f.tenant, job)
	if err != nil || len(recs) != 1 || recs[0].PolicyDigest != "sha256:p1" {
		t.Fatalf("the refusal does not record the policy it was made under: %+v %v", recs, err)
	}

	// Policy p1 reported again (a flip back, a restart, a kill switch
	// released): nothing is offered.
	if n, err := f.cmds.ForgetRefusalsOf(f.ctx, f.tenant, a, "sha256:p1"); err != nil || n != 0 {
		t.Fatalf("same policy lifted %d exclusions (err %v)", n, err)
	}
	if f.claim(a)[job] {
		t.Fatal("the sensor claimed the job again under the policy it refused it under")
	}

	// A new policy offers it once; the sensor refuses under p2; a flip back
	// to p1 and again to p2 offers nothing.
	report("sha256:p2")
	if n, err := f.cmds.ForgetRefusalsOf(f.ctx, f.tenant, a, "sha256:p2"); err != nil || n != 1 {
		t.Fatalf("new policy lifted %d exclusions (err %v), want 1", n, err)
	}
	if !f.claim(a)[job] {
		t.Fatal("the sensor was not offered the job under a new policy")
	}
	f.refuse(a, job, ref, "")
	for _, key := range []string{"sha256:p1", "sha256:p2", "sha256:p1", "sha256:p2"} {
		if n, err := f.cmds.ForgetRefusalsOf(f.ctx, f.tenant, a, key); err != nil || n != 0 {
			t.Fatalf("flip to %s lifted %d exclusions (err %v)", key, n, err)
		}
		if f.claim(a)[job] {
			t.Fatalf("the sensor claimed the job again after a flip to %s", key)
		}
	}

	// Another tenant's forget lifts nothing, even for a policy not seen.
	other := seedTestTenant(f.ctx, t, openSensorDB(t))
	if n, err := f.cmds.ForgetRefusalsOf(f.ctx, other, a, "sha256:p3"); err != nil || n != 0 {
		t.Fatalf("another tenant lifted %d exclusions (err %v)", n, err)
	}
}

// Once the host allows private networks, the sensor gets back exactly the
// jobs it refused for that: not one it refused for another reason, not one
// it refused for both, and nothing of another organization.
func TestRefusal_PrivateNetworksAllowedOffersOnlyThoseJobs(t *testing.T) {
	f, ids := newRefusalFixture(t, 1)
	a := ids[0]
	private := &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow_private", Detail: "10.60.0.5 is a private address"}
	policy := &sensor.DispatchRefusal{Layer: "local", Rule: "targets.allow", Detail: "outside"}
	onlyPrivate, onlyPolicy, both := f.routedJob(true), f.routedJob(true), f.routedJob(true)
	// The sensor gets one job at a time and refuses each for its reason.
	refuseAll := func(reasons map[shared.ID]*sensor.DispatchRefusal) {
		t.Helper()
		for range reasons {
			got := f.claim(a)
			if len(got) == 0 {
				t.Fatal("no job offered")
			}
			for id := range got {
				f.refuse(a, id, reasons[id], "")
			}
		}
	}
	refuseAll(map[shared.ID]*sensor.DispatchRefusal{onlyPrivate: private, onlyPolicy: policy, both: policy})
	if n, err := f.cmds.ForgetRefusalsOf(f.ctx, f.tenant, a, "sha256:other"); err != nil || n != 3 {
		t.Fatalf("set-up: lifted %d, %v", n, err)
	}
	refuseAll(map[shared.ID]*sensor.DispatchRefusal{onlyPrivate: private, onlyPolicy: policy, both: private})

	other := seedTestTenant(f.ctx, t, openSensorDB(t))
	if n, err := f.cmds.ForgetPrivateRefusalsOf(f.ctx, other, a); err != nil || n != 0 {
		t.Fatalf("another tenant lifted %d exclusions (err %v)", n, err)
	}
	if n, err := f.cmds.ForgetPrivateRefusalsOf(f.ctx, f.tenant, a); err != nil || n != 1 {
		t.Fatalf("lifted %d exclusions (err %v), want 1", n, err)
	}
	if got := f.claim(a); len(got) != 1 || !got[onlyPrivate] {
		t.Fatalf("offered again: %v, want only %s", got, onlyPrivate)
	}
}
