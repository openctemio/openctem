package feedrelay

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeDirect struct {
	d vulnfeed.Delivery
	// during runs while the delivery is read (a concurrent save).
	during func()
}

func (f *fakeDirect) Delivery(context.Context) (vulnfeed.Delivery, error) {
	if f.during != nil {
		f.during()
	}
	return f.d, nil
}

type memNotifier struct{ subjects, bodies []string }

func (n *memNotifier) NotifyAdmins(_ context.Context, subject, body string) error {
	n.subjects, n.bodies = append(n.subjects, subject), append(n.bodies, body)
	return nil
}

func (n *memNotifier) switched() int {
	c := 0
	for _, s := range n.subjects {
		if strings.Contains(s, "switched to relay") {
			c++
		}
	}
	return c
}

type switchFixture struct {
	*fixture
	direct *fakeDirect
	note   *memNotifier
	audit  *memAudit
}

// newSwitchFixture is a direct-mode installation that never got the feed
// and cannot reach it.
func newSwitchFixture(t *testing.T) *switchFixture {
	t.Helper()
	f := &switchFixture{fixture: newFixture(t), note: &memNotifier{}, audit: &memAudit{},
		direct: &fakeDirect{d: vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeUnreachable, FailingSince: tNow.Add(-time.Minute)}}}
	f.settings = direct(t)
	return f
}

// run is one reconcile of a fresh replica.
func (f *switchFixture) run(t *testing.T) {
	t.Helper()
	f.now = f.now.Add(time.Second)
	svc := f.newService(t, t.TempDir())
	svc.SetAudit(f.audit)
	svc.SetNotifier(f.note)
	svc.SetDirectDelivery(f.direct)
	if _, err := svc.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (f *switchFixture) stored(t *testing.T) feedSetting {
	t.Helper()
	var m feedSetting
	if err := json.Unmarshal(f.settings.m[ModeKey].Value, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (f *switchFixture) hostRelay(t *testing.T, sn *sensor.Sensor) {
	t.Helper()
	tok := f.relayToken(t, "host relay")
	f.enroll(tok, sn)
}

func (f *switchFixture) assertMode(t *testing.T, mode string, switches int) {
	t.Helper()
	if got := f.stored(t).Mode; got != mode {
		t.Fatalf("mode %s, want %s", got, mode)
	}
	if a, n := len(f.audit.actions(ActionRelayAutoSwitched)), f.note.switched(); a != switches || n != switches {
		t.Fatalf("switch audits %d, notices %d, want %d", a, n, switches)
	}
}

func TestSwitchesToTheHostRelayOnce(t *testing.T) {
	f := newSwitchFixture(t)
	f.relay.Name = "<relay>"
	f.hostRelay(t, f.relay)
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
	row := f.audit.actions(ActionRelayAutoSwitched)[0]
	b, _ := json.Marshal(row)
	for _, want := range []string{f.relay.ID.String(), feedstatus.CodeUnreachable, "token_id"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("audit row without %q: %s", want, b)
		}
	}
	for _, body := range f.note.bodies {
		if strings.Contains(body, "<relay>") {
			t.Fatal("the sensor name is not escaped")
		}
	}
}

// Every feedstatus code is named here: a new code fails this test until it
// is classified.
func TestOnlyAFailureToReachTheFeedSwitches(t *testing.T) {
	switches := map[string]bool{
		"unreachable": true, "http_status": true, "proxy_refused": true, "proxy_unreachable": true,
		"publisher_empty": false, "signature_invalid": false, "keyset_rollback": false, "sequence_rollback": false,
		"expired": false, "bundle_invalid": false, "guard_refused": false, "empty_feed": false, "disabled": false,
		"not_configured": false, "interrupted": false, "failed": false, "source_stale": false,
		"blocked_address": false, "config_invalid": false,
	}
	file, err := parser.ParseFile(token.NewFileSet(), "../feedstatus/feedstatus.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || !strings.HasPrefix(spec.Names[0].Name, "Code") || len(spec.Values) != 1 {
			return true
		}
		lit, ok := spec.Values[0].(*ast.BasicLit)
		if !ok {
			return true
		}
		code, _ := strconv.Unquote(lit.Value)
		seen++
		if _, ok := switches[code]; !ok {
			t.Errorf("code %q is not classified: does it mean the feed cannot be reached?", code)
		}
		return true
	})
	if seen != len(switches) {
		t.Errorf("%d codes declared, %d classified", seen, len(switches))
	}
	for code, want := range switches {
		f := newSwitchFixture(t)
		f.direct.d.Code = code
		f.hostRelay(t, f.relay)
		f.run(t)
		if got := f.stored(t).Mode == ModeRelay; got != want {
			t.Errorf("%s: switched %v, want %v", code, got, want)
		}
	}
}

func TestAFeedThatWorkedSwitchesAfterSixHours(t *testing.T) {
	f := newSwitchFixture(t)
	f.hostRelay(t, f.relay)
	f.direct.d.LastSuccess, f.direct.d.FailingSince = tNow.Add(-time.Hour), tNow.Add(-30*time.Minute)
	f.run(t)
	f.assertMode(t, ModeDirect, 0)
	f.direct.d.LastSuccess, f.direct.d.FailingSince = tNow.Add(-7*time.Hour), tNow.Add(-6*time.Hour-time.Minute)
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
}

func TestAdministratorChoiceAfterTheTokenIsKept(t *testing.T) {
	f := newSwitchFixture(t)
	f.hostRelay(t, f.relay)
	f.direct.d.Enabled = false // designate without switching
	f.run(t)
	f.now = f.now.Add(time.Minute)
	svc := f.newService(t, t.TempDir())
	st, _ := svc.Get(context.Background())
	if _, err := svc.Update(context.Background(), superAdmin(t), ModeDirect, ids(f.relay), st.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	f.direct.d.Enabled = true
	f.run(t)
	f.assertMode(t, ModeDirect, 0)
	if m := f.stored(t); m.ChosenBy == "" || m.ChosenAt.IsZero() || len(m.HostRelays) != 1 {
		t.Fatalf("choice not recorded: %+v", m)
	}
	// A relay added with a token issued after that choice does switch.
	f.now = f.now.Add(time.Minute)
	f.hostRelay(t, f.shared2)
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
}

func TestNoSwitchWithoutARecordedOrigin(t *testing.T) {
	// A token of an earlier release has no issue time.
	f := newSwitchFixture(t)
	tok := shared.NewID()
	f.settings.m[ModeKey] = platformsetting.State{Version: 1, Value: json.RawMessage(
		`{"mode":"direct","relay_tokens":[{"id":"` + tok.String() + `","expires_at":"` + tNow.Add(time.Hour).Format(time.RFC3339) + `"}]}`)}
	f.enroll(tok, f.relay)
	f.run(t)
	f.assertMode(t, ModeDirect, 0)
	if m := f.stored(t); len(m.SensorIDs) != 1 || len(m.HostRelays) != 0 {
		t.Fatalf("designated without origin: %+v", m)
	}
}

func TestNoSwitchToARelayThatCannotTakeOver(t *testing.T) {
	for name, mutate := range map[string]func(f *switchFixture){
		"offline":    func(f *switchFixture) { seen := tNow.Add(-time.Hour); f.relay.LastSeenAt = &seen },
		"never seen": func(f *switchFixture) { f.relay.LastSeenAt = nil },
		"disabled":   func(f *switchFixture) { f.relay.Status = sensor.SensorStatusDisabled },
		"paused":     func(f *switchFixture) { since := tNow.Add(-time.Minute); f.relay.PausedAt = &since },
		"feed off":   func(f *switchFixture) { f.direct.d.Enabled = false },
		"working":    func(f *switchFixture) { f.direct.d = vulnfeed.Delivery{Enabled: true, LastSuccess: tNow} },
	} {
		f := newSwitchFixture(t)
		f.hostRelay(t, f.relay)
		f.direct.d.Enabled = false
		f.run(t) // designated
		f.direct.d.Enabled = true
		mutate(f)
		f.run(t)
		if f.stored(t).Mode != ModeDirect {
			t.Errorf("%s: switched", name)
		}
	}
}

func TestRelayModeIsNeverSwitchedBack(t *testing.T) {
	f := newSwitchFixture(t)
	f.hostRelay(t, f.relay)
	f.run(t)
	f.direct.d = vulnfeed.Delivery{Enabled: true, LastSuccess: f.now}
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
}

func TestAConcurrentSaveWinsOverTheSwitch(t *testing.T) {
	f := newSwitchFixture(t)
	f.hostRelay(t, f.relay)
	f.direct.d.Enabled = false
	f.run(t)
	f.direct.d.Enabled = true
	saved := false
	f.direct.during = func() {
		if saved {
			return
		}
		saved = true
		svc := f.newService(t, t.TempDir())
		st, _ := svc.Get(context.Background())
		if _, err := svc.Update(context.Background(), superAdmin(t), ModeDirect, ids(f.relay), st.Version, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	f.run(t)
	f.assertMode(t, ModeDirect, 0)
}

// A token registered on an installation that already got the feed directly
// and has no stored setting does not put it in relay mode.
func TestRelayTokenDoesNotMoveAWorkingInstallToRelay(t *testing.T) {
	s := &memSettings{m: map[string]platformsetting.State{}}
	seeded, err := RegisterRelayToken(context.Background(), s,
		RelayToken{ID: shared.NewID().String(), ExpiresAt: tNow.Add(time.Hour)}, true, tNow)
	if err != nil || seeded {
		t.Fatalf("seeded %v %v", seeded, err)
	}
	var m feedSetting
	_ = json.Unmarshal(s.m[ModeKey].Value, &m)
	if m.Mode != ModeDirect || len(m.RelayTokens) != 1 || !m.RelayTokens[0].IssuedAt.Equal(tNow) {
		t.Fatalf("stored: %+v", m)
	}
}

func TestShortWaitsForARelayThatIsComingUp(t *testing.T) {
	f := newFixture(t)
	f.settings = direct(t)
	f.svc = f.newService(t, t.TempDir())
	ctx := context.Background()
	wait := func(sn *sensor.Sensor) (time.Duration, error) {
		n, retry, err := f.newService(t, t.TempDir()).Next(ctx, sn)
		if n != nil {
			t.Fatal("a round in direct mode")
		}
		return retry, err
	}
	fresh := platformSensor(t)
	fresh.CreatedAt = f.now.Add(-time.Minute)
	if retry, err := wait(fresh); err != nil || retry != 15*time.Second {
		t.Fatalf("new platform sensor without a report: %v %v", retry, err)
	}
	fresh.CreatedAt = f.now.Add(-11 * time.Minute)
	if _, err := wait(fresh); err == nil {
		t.Fatal("an old sensor without the capability was not refused")
	}
	org := *f.org
	org.Reported.Capabilities, org.CreatedAt = nil, f.now
	if _, err := wait(&org); err == nil {
		t.Fatal("an organization's sensor was not refused")
	}
	if retry, err := wait(f.shared2); err != nil || retry != time.Minute {
		t.Fatalf("unused: %v %v", retry, err)
	}
	tok := f.relayToken(t, "host relay")
	f.enroll(tok, f.relay)
	if retry, err := wait(f.relay); err != nil || retry != 15*time.Second {
		t.Fatalf("pending: %v %v", retry, err)
	}
	f.reconcileFresh(t)
	if retry, err := wait(f.relay); err != nil || retry != 15*time.Second {
		t.Fatalf("designated: %v %v", retry, err)
	}
}

// Our server answering with an error moves a feed that never worked (a
// filtering proxy answers 403), never one that worked before.
func TestSwitchOnAnErrorAnswerOnlyIfTheFeedNeverWorked(t *testing.T) {
	failing := vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeHTTPStatus, FailingSince: tNow.Add(-7 * time.Hour)}
	f := newSwitchFixture(t)
	f.hostRelay(t, f.relay)
	f.direct.d = failing
	f.direct.d.LastSuccess = tNow.Add(-8 * time.Hour)
	f.run(t)
	f.assertMode(t, ModeDirect, 0)
	f.direct.d = failing
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
}

// The delivery setting reports when it was last written, so that the import
// runs at once after a save.
func TestDeliveryChangedAt(t *testing.T) {
	f := newSwitchFixture(t)
	f.hostRelay(t, f.relay)
	f.svc = f.newService(t, t.TempDir())
	before := f.svc.DeliveryChangedAt(context.Background())
	f.run(t)
	f.assertMode(t, ModeRelay, 1)
	if at := f.svc.DeliveryChangedAt(context.Background()); !at.After(before) {
		t.Fatalf("changed at %v, before %v", at, before)
	}
}
