package feedrelay

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type memAudit struct {
	admin.AuditLogRepository
	mu   sync.Mutex
	rows []*admin.AuditLog
}

func (a *memAudit) Create(_ context.Context, l *admin.AuditLog) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = append(a.rows, l)
	return nil
}

func (a *memAudit) actions(action string) []*admin.AuditLog {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []*admin.AuditLog
	for _, r := range a.rows {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

func (f *fixture) relayToken(t *testing.T, reason string) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := RegisterRelayToken(context.Background(), f.settings, RelayToken{ID: id.String(), ExpiresAt: f.now.Add(30 * time.Minute), Reason: reason}, false, f.now); err != nil {
		t.Fatal(err)
	}
	return id
}

// enroll makes sn the sensor that completed pairing with tok.
func (f *fixture) enroll(tok shared.ID, sn *sensor.Sensor) {
	f.sensors[sn.ID] = sn
	f.store.tokens[tok] = sn.ID
}

func (f *fixture) reconcileFresh(t *testing.T) *Service {
	t.Helper()
	svc := f.newService(t, t.TempDir()) // fresh setting cache
	audit := &memAudit{}
	svc.SetAudit(audit)
	if _, err := svc.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.lastAudit = audit
	return svc
}

func direct(t *testing.T) *memSettings {
	t.Helper()
	return &memSettings{m: map[string]platformsetting.State{ModeKey: {Value: json.RawMessage(`{"mode":"direct"}`), Version: 1}}}
}

// A new installation (nothing stored) starts in relay mode; an existing one
// keeps its mode. The same token twice is recorded once.
func TestRegisterRelayTokenSeedsOnlyANewInstall(t *testing.T) {
	ctx := context.Background()
	fresh := &memSettings{m: map[string]platformsetting.State{}}
	tok := RelayToken{ID: shared.NewID().String(), ExpiresAt: tNow.Add(time.Hour), Reason: "relay\n<b>one</b>"}
	if seeded, err := RegisterRelayToken(ctx, fresh, tok, false, tNow); err != nil || !seeded {
		t.Fatalf("new install: %v %v", seeded, err)
	}
	if seeded, err := RegisterRelayToken(ctx, fresh, tok, false, tNow); err != nil || seeded {
		t.Fatalf("same token again: %v %v", seeded, err)
	}
	var m feedSetting
	_ = json.Unmarshal(fresh.m[ModeKey].Value, &m)
	if m.Mode != ModeRelay || len(m.RelayTokens) != 1 || m.RelayTokens[0].Reason != "relaybone/b" {
		t.Fatalf("stored: %+v", m)
	}

	existing := direct(t)
	if seeded, err := RegisterRelayToken(ctx, existing, tok, false, tNow); err != nil || seeded {
		t.Fatalf("existing install: %v %v", seeded, err)
	}
	_ = json.Unmarshal(existing.m[ModeKey].Value, &m)
	if m.Mode != ModeDirect || len(m.RelayTokens) != 1 {
		t.Fatalf("existing install switched or token lost: %+v", m)
	}
	if _, err := RegisterRelayToken(ctx, existing, RelayToken{ID: "not-an-id"}, false, tNow); err == nil {
		t.Fatal("a malformed token id was recorded")
	}
	// Bounded: the oldest entries go first.
	for range maxRelayTokens + 5 {
		_, _ = RegisterRelayToken(ctx, existing, RelayToken{ID: shared.NewID().String(), ExpiresAt: tNow.Add(time.Hour)}, false, tNow)
	}
	_ = json.Unmarshal(existing.m[ModeKey].Value, &m)
	if len(m.RelayTokens) != maxRelayTokens {
		t.Fatalf("pending list not bounded: %d", len(m.RelayTokens))
	}
}

// The sensor that enrolled with a relay token is designated once it can
// relay, in direct mode too (the mode is not changed), with a critical
// audit row carrying the token's reason.
func TestRelayTokenDesignatesOnEnrollment(t *testing.T) {
	f := newFixture(t)
	f.settings = direct(t)
	tok := f.relayToken(t, "relay on the platform host")

	sn := platformSensor(t) // enrolled, no feed.relay@1 yet
	f.enroll(tok, sn)
	svc := f.reconcileFresh(t)
	if got, _ := svc.Get(context.Background()); len(got.SensorIDs) != 0 || got.PendingRelays != 1 || !got.Bootstrap {
		t.Fatalf("designated before it can relay: %+v", got)
	}
	sn.Reported.Capabilities = []string{Capability}
	svc = f.reconcileFresh(t)
	got, _ := svc.Get(context.Background())
	if !slices.Equal(got.SensorIDs, []string{sn.ID.String()}) || got.Mode != ModeDirect || got.PendingRelays != 0 {
		t.Fatalf("after enrollment: %+v", got)
	}
	rows := f.lastAudit.actions(ActionRelayDesignated)
	if len(rows) != 1 || rows[0].Severity != admin.SeverityCritical || rows[0].RequestBody["reason"] != "relay on the platform host" ||
		rows[0].RequestBody["sensor_id"] != sn.ID.String() {
		t.Fatalf("audit: %+v", rows)
	}
	// Done once: the next tick writes nothing more.
	f.reconcileFresh(t)
	if len(f.lastAudit.rows) != 0 {
		t.Fatal("designated twice")
	}
}

// An organization's sensor can never relay, even when it presented a relay
// token's id (the repository only matches platform pairings; this proves
// the service's own check too). The token is given up after its grace.
func TestRelayTokenNeverDesignatesAnOrganizationSensor(t *testing.T) {
	f := newFixture(t)
	tok := f.relayToken(t, "")
	f.store.tokens[tok] = f.org.ID
	svc := f.reconcileFresh(t)
	if got, _ := svc.Get(context.Background()); len(got.SensorIDs) != 0 {
		t.Fatalf("organization sensor designated: %+v", got)
	}
	f.now = f.now.Add(30*time.Minute + eligibleGrace + time.Minute)
	svc = f.reconcileFresh(t)
	if got, _ := svc.Get(context.Background()); len(got.SensorIDs) != 0 || got.PendingRelays != 0 {
		t.Fatalf("after the grace: %+v", got)
	}
	if n, _, err := svc.Next(context.Background(), f.org); n != nil || err == nil {
		t.Fatal("organization sensor offered a round")
	}
}

// Past three relays the sensor is enrolled, not designated, and named in
// OverLimit; an administrator's save clears the notice but keeps tokens
// still waiting for their sensor.
func TestRelayTokenOverTheLimit(t *testing.T) {
	f := newFixture(t)
	f.designate(t, f.relay.ID, f.shared2.ID, f.shared3.ID)
	tok := f.relayToken(t, "fourth")
	waiting := f.relayToken(t, "not enrolled yet")
	fourth := platformSensor(t, Capability)
	f.enroll(tok, fourth)
	svc := f.reconcileFresh(t)
	got, _ := svc.Get(context.Background())
	if len(got.SensorIDs) != MaxRelays || slices.Contains(got.SensorIDs, fourth.ID.String()) ||
		!slices.Equal(got.OverLimit, []string{fourth.ID.String()}) || got.PendingRelays != 1 {
		t.Fatalf("over the limit: %+v", got)
	}
	if len(f.lastAudit.actions(ActionRelayDesignated)) != 0 {
		t.Fatal("an undesignated sensor was audited as designated")
	}
	if _, err := svc.Update(context.Background(), superAdmin(t), ModeRelay, ids(f.relay, fourth), got.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	got, _ = svc.Get(context.Background())
	if len(got.OverLimit) != 0 || got.PendingRelays != 1 {
		t.Fatalf("after the save: %+v", got)
	}
	var m feedSetting
	_ = json.Unmarshal(f.settings.m[ModeKey].Value, &m)
	if len(m.RelayTokens) != 1 || m.RelayTokens[0].ID != waiting.String() {
		t.Fatalf("pending token lost: %+v", m.RelayTokens)
	}
}

// A token nobody enrolled with is dropped an hour after it expired.
func TestRelayTokenExpiresUnused(t *testing.T) {
	f := newFixture(t)
	f.relayToken(t, "")
	svc := f.reconcileFresh(t)
	if got, _ := svc.Get(context.Background()); got.PendingRelays != 1 {
		t.Fatalf("dropped too early: %+v", got)
	}
	f.now = f.now.Add(30*time.Minute + enrollGrace + time.Minute)
	svc = f.reconcileFresh(t)
	if got, _ := svc.Get(context.Background()); got.PendingRelays != 0 || got.Bootstrap {
		t.Fatalf("kept after the grace: %+v", got)
	}
}
