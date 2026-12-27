package easmdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/internal/app/lookupjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func namedCollector(domain string, asked *int) *fakeCollector {
	return &fakeCollector{out: func(dnsposture.Input) (dnsposture.Output, error) {
		*asked++
		return dnsposture.Output{Domain: domain}, nil
	}}
}

// Only the chosen way is ever asked. When the choice cannot be read nothing is
// asked: the platform never falls back to its own DNS.
func TestRoutedAsksOnlyTheChosenWay(t *testing.T) {
	ctx, in := context.Background(), dnsposture.Input{Domain: "example.com", Sets: []dnsposture.Set{dnsposture.SetEmail}}
	for name, c := range map[string]struct {
		way            Way
		direct, sensor int
		fails          bool
	}{
		"not set":    {nil, 1, 0, false},
		"direct":     {func(context.Context) (bool, error) { return false, nil }, 1, 0, false},
		"sensor":     {func(context.Context) (bool, error) { return true, nil }, 0, 1, false},
		"unreadable": {func(context.Context) (bool, error) { return false, errors.New("database is down") }, 0, 0, true},
	} {
		var direct, sensor int
		r := Routed{Way: c.way, Direct: namedCollector("direct", &direct), Sensor: namedCollector("sensor", &sensor)}
		_, err := r.Collect(ctx, shared.NewID(), in)
		if direct != c.direct || sensor != c.sensor || (err != nil) != c.fails {
			t.Errorf("%s: direct %d sensor %d err %v", name, direct, sensor, err)
		}
		if c.fails && !IsWaiting(err) {
			t.Errorf("%s: %v does not wait", name, err)
		}
	}
}

func runWith(t *testing.T, answer func(domain string) error, names ...string) (*memStore, RunResult, *fakeJobs, int) {
	t.Helper()
	targets := make([]Target, 0, len(names))
	for _, n := range names {
		targets = append(targets, Target{AssetID: shared.NewID(), Name: n})
	}
	store := newMemStore(targets...)
	asked := 0
	jobs := &fakeJobs{answer: func(in dnsposture.Input) (json.RawMessage, error) {
		asked++
		if err := answer(in.Domain); err != nil {
			return nil, err
		}
		out := dnsposture.Output{Domain: in.Domain, ResolverValidates: dnsposture.ValidatesUnknown, Sets: []dnsposture.SetStatus{{Set: dnsposture.SetDelegation, Complete: true}}}
		for _, n := range in.Names {
			out.Answers = append(out.Answers, answered(n, "A", "NXDOMAIN"), answered(n, "NS", "NXDOMAIN"))
		}
		return json.Marshal(out)
	}}
	res, err := NewService(ThroughSensor{Jobs: jobs}, store, store, logger.NewNop()).MonitorTenant(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	return store, res, jobs, asked
}

// Without a sensor the run ends at once. No name is marked as checked, so all
// of them are due again as soon as a sensor is there, and what was found
// before stays with its date.
func TestNoSensorLeavesNamesDue(t *testing.T) {
	store, res, _, asked := runWith(t, func(string) error { return lookupjob.ErrUnavailable }, "a.example.com", "b.example.net", "c.example.org")
	if asked != 1 || res.Checked != 0 || len(store.states) != 0 {
		t.Fatalf("asked %d, %+v, states %v", asked, res, store.states)
	}
}

// What was collected before the sensor went away counts.
func TestSensorGoesAwayHalfWay(t *testing.T) {
	store, res, _, asked := runWith(t, func(domain string) error {
		if domain == "example.net" {
			return fmt.Errorf("ask: %w", lookupjob.ErrUnavailable)
		}
		return nil
	}, "a.example.com", "b.example.net", "c.example.org")
	if asked != 2 || res.Checked != 1 || len(store.states) != 1 {
		t.Fatalf("asked %d, %+v, states %v", asked, res, store.states)
	}
}

// One domain that gets no answer in time does not hold the others up, and goes
// to the end of the line. Two in a row mean the sensor does not answer.
func TestNoAnswerInTime(t *testing.T) {
	store, res, _, asked := runWith(t, func(domain string) error {
		if domain == "example.com" {
			return lookupjob.ErrTimeout
		}
		return nil
	}, "a.example.com", "b.example.net", "c.example.org")
	if asked != 3 || res.Checked != 3 || res.Unknown != 1 || len(store.states) != 3 {
		t.Fatalf("one timeout: asked %d, %+v, states %v", asked, res, store.states)
	}
	_, res, _, asked = runWith(t, func(string) error { return lookupjob.ErrTimeout }, "a.example.com", "b.example.net", "c.example.org", "d.example.co.uk")
	if asked != 2 || res.Checked != 2 || res.Unknown != 2 {
		t.Fatalf("a silent sensor: asked %d, %+v", asked, res)
	}
}

// A name of an internal zone says why it is not checked, and does not stop
// the run.
func TestInternalNameHasItsOwnOutcome(t *testing.T) {
	store, res, _, asked := runWith(t, func(string) error { return nil }, "db.corp.lan", "a.example.com")
	k := store.targets[0].AssetID.String() + "|dangling"
	if asked != 1 || res.Checked != 2 || res.Unknown != 1 || store.states[k] != OutcomeInternalDomain || store.errs[k] != "" {
		t.Fatalf("asked %d, %+v, outcome %q error %q", asked, res, store.states[k], store.errs[k])
	}
	if !Undecided(OutcomeInternalDomain) {
		t.Fatal("an unchecked name is taken for decided")
	}
}

// An installation without a job signer has no lookup service at all. That is
// "no sensor", not a crash.
func TestNoSignerIsNoSensor(t *testing.T) {
	var none *lookupjob.Service
	_, err := ThroughSensor{Jobs: none}.Collect(context.Background(), shared.NewID(),
		dnsposture.Input{Domain: "example.com", Sets: []dnsposture.Set{dnsposture.SetEmail}})
	if !waitsFor(err, WaitNoSensor) {
		t.Fatalf("got %v", err)
	}
}
