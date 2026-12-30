package scanrun

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// overCapOf derives the last step of the fixture as the given stage from
// the port scan's outputs, and returns what it counted as over the cap: in
// the plan's reasons, in the metric, and the inputs of the stage.
func overCapOf(t *testing.T, f *chainFixture, key stage.Key, prior map[string]scanrun.RunTarget, wave bool) (skipped map[string]int, metric float64, inputs int) {
	t.Helper()
	st, ok := stage.Lookup(key)
	if !ok {
		t.Fatalf("no stage %s", key)
	}
	counter := metrics.ScanStageTargetsSkipped.WithLabelValues(scanrun.ReasonOverCap)
	before := testutil.ToFloat64(counter)
	skipped = map[string]int{}
	d, err := f.s.deriveStage(context.Background(), f.run, f.tpl.Steps[3], st,
		[]feedingPred{{key: "ports", run: f.sr["ports"]}}, map[string]bool{}, prior, nil, false, skipped, wave)
	if err != nil {
		t.Fatal(err)
	}
	return skipped, testutil.ToFloat64(counter) - before, d.inputs
}

// mergedFixture: the outputs hold two origins and the three names and ports
// they cover, all of them read.
func mergedFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := newChainFixture(t)
	f.output("ports", "https://www.acme.com", "service", "http", "")
	f.output("ports", "http://203.0.113.7:8080", "service", "http", "")
	f.output("ports", "www.acme.com", "subdomain", "", "")
	f.output("ports", "203.0.113.7", "ip_address", "", "")
	f.output("ports", "www.acme.com:443:tcp", "service", "open_port", "")
	return f
}

// Names merged into the origin that serves them were all read: none of them
// is over the cap, in a first planning and in the closing wave of a stream.
func TestDeriveStage_MergedNamesAreNotOverCap(t *testing.T) {
	for name, prior := range map[string]map[string]scanrun.RunTarget{
		"first planning": nil,
		"closing wave": {"https://www.acme.com": {StageKey: "http", TargetKey: "https://www.acme.com",
			Decision: scanrun.TargetPlanned}},
	} {
		t.Run(name, func(t *testing.T) {
			skipped, metric, inputs := overCapOf(t, mergedFixture(t), stage.VulnTemplates, prior, false)
			if skipped[scanrun.ReasonCoveredByOrigin] != 3 {
				t.Fatalf("skipped = %v, want 3 covered by their origin", skipped)
			}
			if n := skipped[scanrun.ReasonOverCap]; n != 0 || metric != 0 {
				t.Errorf("over cap = %d (metric %v), want 0: every output was read", n, metric)
			}
			if want := 2 - len(prior); inputs != want {
				t.Errorf("inputs = %d, want %d", inputs, want)
			}
		})
	}
}

// Outputs past the read limit are counted exactly, whether names are merged
// into origins or named ports are added; a wave that is not the last leaves
// the count to the closing one.
func TestDeriveStage_UnreadOutputsAreOverCap(t *testing.T) {
	merged := func(t *testing.T) *chainFixture { return mergedFixture(t) }
	named := func(t *testing.T) *chainFixture {
		return portScanFixture(t, &tenantNameAddrs{addrs: map[string][]string{"www.acme.com": {"203.0.113.5", "203.0.113.6"}}})
	}
	for _, c := range []struct {
		name    string
		fixture func(*testing.T) *chainFixture
		stage   stage.Key
		wave    bool
		inputs  int // read and taken
	}{
		{"names merged", merged, stage.VulnTemplates, false, 2},
		{"named ports added", named, stage.ProbeHTTP, false, 5},
		{"named ports added, wave", named, stage.ProbeHTTP, true, 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := c.fixture(t)
			f.hops.unread = 2
			want := 2
			if c.wave {
				want = 0
			}
			skipped, metric, inputs := overCapOf(t, f, c.stage, nil, c.wave)
			if n := skipped[scanrun.ReasonOverCap]; n != want || metric != float64(want) {
				t.Errorf("over cap = %d (metric %v), want %d", n, metric, want)
			}
			if inputs != c.inputs+want {
				t.Errorf("inputs = %d, want %d", inputs, c.inputs+want)
			}
		})
	}
}
