package feedrelay

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	dom "github.com/openctemio/openctem/server/pkg/domain/feedrelay"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

func TestStateOfFirstMatchWins(t *testing.T) {
	ago := tNow.Add(-time.Minute)
	healthy := vulnfeed.Delivery{Enabled: true, PublishedAt: tNow.Add(-time.Hour), LastSuccess: ago}
	unreachable := vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeUnreachable, FailingSince: ago}
	never := vulnfeed.Delivery{Enabled: true}
	ref := &SensorRef{ID: "s", Name: "edge"}
	seen := []relayView{{ref: *ref, seen: true}}
	gone := []relayView{{ref: *ref}}
	with := func(d vulnfeed.Delivery, f func(*vulnfeed.Delivery)) vulnfeed.Delivery { f(&d); return d }

	for name, c := range map[string]struct {
		in     stateInput
		state  string
		reason string
	}{
		"off":            {stateInput{feed: vulnfeed.Delivery{}}, StateOff, ""},
		"offline folder": {stateInput{feed: with(healthy, func(d *vulnfeed.Delivery) { d.Folder = true })}, StateOfflineFolder, ""},
		"refused data": {stateInput{feed: with(unreachable, func(d *vulnfeed.Delivery) { d.Code = feedstatus.CodeSignatureInvalid }), ready: ref},
			StateAttention, feedstatus.CodeSignatureInvalid},
		"refused relayed data": {stateInput{relay: true, feed: healthy, relays: seen, refused: dom.CodePinMismatch}, StateAttention, dom.CodePinMismatch},
		"old data": {stateInput{feed: with(healthy, func(d *vulnfeed.Delivery) { d.PublishedAt = tNow.Add(-100 * time.Hour) })},
			StateAttention, feedstatus.CodeSourceStale},
		"applying": {stateInput{feed: with(never, func(d *vulnfeed.Delivery) { d.Running, d.ChunksDone, d.ChunksTotal = true, 2, 9 })}, StateApplying, ""},
		"downloading": {stateInput{relay: true, feed: healthy, relays: seen, downloading: &Progress{Phase: "download", Done: 1, Total: 2, Unit: "bytes"}},
			StateDownloading, ""},
		"no internet":                       {stateInput{relay: true, feed: healthy, relays: seen, noInternet: true}, StateMachineNoInternet, ""},
		"offline above up to date":          {stateInput{relay: true, feed: healthy, relays: gone}, StateMachineOffline, ""},
		"offline above no internet":         {stateInput{relay: true, feed: healthy, relays: gone, noInternet: true}, StateMachineOffline, ""},
		"up to date":                        {stateInput{feed: healthy}, StateUpToDate, ""},
		"up to date by relay":               {stateInput{relay: true, feed: healthy, relays: seen}, StateUpToDate, ""},
		"working direct ignores a bad host": {stateInput{feed: healthy, unusable: ref, unusableReason: ReasonPaused}, StateUpToDate, ""},
		"unusable":                          {stateInput{feed: unreachable, unusable: ref, unusableReason: ReasonTurnedOff, ready: ref}, StateMachineUnusable, ReasonTurnedOff},
		"connected":                         {stateInput{relay: true, feed: never, relays: seen}, StateConnected, ""},
		"sensor ready":                      {stateInput{feed: unreachable, ready: ref, waitingUntil: &ago}, StateSensorReady, ""},
		"sensor ready, none chosen":         {stateInput{relay: true, feed: never, ready: ref}, StateSensorReady, ""},
		"a working direct offers nothing":   {stateInput{feed: never, ready: ref}, StateStarting, ""},
		"waiting":                           {stateInput{feed: unreachable, waitingUntil: &ago}, StateWaiting, ""},
		"loading":                           {stateInput{feed: with(never, func(d *vulnfeed.Delivery) { d.Running = true })}, StateLoading, ""},
		"needs a machine":                   {stateInput{feed: unreachable}, StateNeedsMachine, ""},
		"relay mode without a relay":        {stateInput{relay: true, feed: never}, StateNeedsMachine, ""},
		"starting":                          {stateInput{feed: never}, StateStarting, ""},
	} {
		c.in.now, c.in.ageLimit = tNow, 72*time.Hour
		if got := stateOf(c.in); got.State != c.state || got.Reason != c.reason {
			t.Errorf("%s: %s %q, want %s %q", name, got.State, got.Reason, c.state, c.reason)
		}
	}
}

// state reads the state on a fresh replica.
func (f *switchFixture) state(t *testing.T) State {
	t.Helper()
	svc := f.newService(t, t.TempDir())
	svc.SetDirectDelivery(f.direct)
	ctx := context.Background()
	st, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cands, err := svc.Candidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s, ok, err := svc.State(ctx, st, cands)
	if err != nil || !ok {
		t.Fatalf("state: %v %v", ok, err)
	}
	return s
}

// only leaves these sensors on the platform.
func (f *switchFixture) only(sns ...*sensor.Sensor) {
	for id := range f.sensors {
		delete(f.sensors, id)
	}
	for _, sn := range sns {
		f.sensors[sn.ID] = sn
	}
}

func TestStateNamesWhyAHostRelayCannotBeUsed(t *testing.T) {
	for name, c := range map[string]struct {
		change func(sn *sensor.Sensor)
		state  string
		reason string
	}{
		"old release":  {func(sn *sensor.Sensor) { sn.Version = "v0.30.0" }, StateMachineUnusable, ReasonOutdated},
		"says nothing": {func(sn *sensor.Sensor) { sn.Version = "" }, StateMachineUnusable, ReasonUnknown},
		"paused":       {func(sn *sensor.Sensor) { sn.Status = sensor.SensorStatusDisabled }, StateMachineUnusable, ReasonPaused},
		"on pause": {func(sn *sensor.Sensor) {
			since := tNow.Add(-time.Minute)
			sn.PausedAt = &since
		}, StateMachineUnusable, ReasonPaused},
		// Its first report may still come.
		"just added": {func(sn *sensor.Sensor) { sn.CreatedAt = tNow }, StateNeedsMachine, ""},
	} {
		f := newSwitchFixture(t)
		sn := platformSensor(t)
		sn.CreatedAt = tNow.Add(-time.Hour)
		c.change(sn)
		f.only(sn)
		f.hostRelay(t, sn)
		got := f.state(t)
		if got.State != c.state || got.Reason != c.reason {
			t.Errorf("%s: %s %q, want %s %q", name, got.State, got.Reason, c.state, c.reason)
		}
		if got.State == StateMachineUnusable && (got.Sensor == nil || got.Sensor.ID != sn.ID.String()) {
			t.Errorf("%s: sensor %+v", name, got.Sensor)
		}
	}
}

// An organization's sensor that enrolled with the token is never named.
func TestStateNeverNamesAnOrganizationSensor(t *testing.T) {
	f := newSwitchFixture(t)
	f.only(f.org)
	seen := tNow
	f.org.LastSeenAt, f.org.Status = &seen, sensor.SensorStatusDisabled
	f.hostRelay(t, f.org)
	if got := f.state(t); got.Sensor != nil || got.State != StateNeedsMachine {
		t.Fatalf("%+v", got)
	}
}

func TestStateFromTokensAndSensors(t *testing.T) {
	f := newSwitchFixture(t)
	f.only()
	if got := f.state(t); got.State != StateNeedsMachine {
		t.Fatalf("no sensor: %+v", got)
	}
	f.relayToken(t, "host relay")
	if got := f.state(t); got.State != StateWaiting || got.WaitingUntil == nil || !got.WaitingUntil.Equal(tNow.Add(30*time.Minute)) {
		t.Fatalf("pending token: %+v", got)
	}
	// An ordinary sensor is only offered.
	sn := platformSensor(t, Capability)
	f.only(sn)
	if got := f.state(t); got.State != StateSensorReady || got.Sensor == nil || got.Sensor.ID != sn.ID.String() {
		t.Fatalf("ordinary sensor: %+v", got)
	}
}

// A relay that reaches no origin is said to have no Internet.
func TestStateRelayWithoutInternet(t *testing.T) {
	f := newSwitchFixture(t)
	f.svc = f.newService(t, t.TempDir())
	f.relayOn(t)
	f.tick(t)
	svc := f.svc
	ctx := context.Background()
	n, _, err := svc.Next(ctx, f.relay)
	if err != nil || n == nil {
		t.Fatalf("next: %v %v", n, err)
	}
	rep := dom.Report{Files: []dom.Outcome{{Name: "keyset.dsse.json", Status: "error", Code: "unreachable"}}}
	if err := svc.Done(ctx, f.relay, n.ID, rep); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	f.direct.d = vulnfeed.Delivery{Enabled: true}
	got := f.state(t)
	if got.State != StateMachineNoInternet || got.Sensor == nil || got.NextAttemptAt == nil {
		t.Fatalf("%+v", got)
	}
}

func TestStateIsAbsentWithoutTheFeed(t *testing.T) {
	f := newFixture(t)
	if _, ok, err := f.svc.State(context.Background(), Status{}, nil); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
}

// The next try the console shows is the one the import controller keeps.
func TestStateNextAttemptIsTheNextImport(t *testing.T) {
	f := newSwitchFixture(t)
	f.svc = f.newService(t, t.TempDir())
	last := tNow.Add(-time.Minute)
	f.direct.d = vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeUnreachable,
		FailingSince: last.Add(-2 * time.Hour), LastAttempt: last}
	got := f.state(t)
	if want := last.Add(vulnfeed.RunInterval); got.NextAttemptAt == nil || !got.NextAttemptAt.Equal(want) {
		t.Fatalf("next attempt %v, want %v", got.NextAttemptAt, want)
	}
	// Saved since: due at once, no later time is promised.
	f.direct.d.ChangedAt = tNow
	if got := f.state(t); got.NextAttemptAt != nil {
		t.Fatalf("next attempt %v after a save", got.NextAttemptAt)
	}
}
