package sensor

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func readySensor() *sensordom.Sensor {
	tid := shared.NewID()
	now := time.Now()
	return &sensordom.Sensor{ID: shared.NewID(), TenantID: &tid, Status: sensordom.SensorStatusActive,
		Health: sensordom.SensorHealthOnline, LastSeenAt: &now}
}

func internalGrant(s *sensordom.Sensor, trust sensordom.TrustLevel) *sensordom.Grant {
	g, _ := sensordom.NewGrantFromProfile(*s.TenantID, s.ID, sensordom.ProfileInternalScanner, nil)
	g.TrustLevel = trust
	return g
}

func zoneOf(s *sensordom.Sensor, ranges ...string) *scanzone.Zone {
	z := &scanzone.Zone{ID: shared.NewID(), TenantID: *s.TenantID, SensorIDs: []shared.ID{s.ID}}
	for _, r := range ranges {
		z.Ranges = append(z.Ranges, netip.MustParsePrefix(r))
	}
	return z
}

func target(t *testing.T, s *sensordom.Sensor, typ scopedom.TargetType, pattern string) *scopedom.Target {
	t.Helper()
	tg, err := scopedom.NewTarget(*s.TenantID, typ, pattern, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func items(r Readiness) map[string]ReadinessItem {
	out := map[string]ReadinessItem{}
	for _, it := range r.Items {
		out[it.Key] = it
	}
	return out
}

func TestBuildReadiness_FixOrderAndBlockers(t *testing.T) {
	s := readySensor()
	r := BuildReadiness(ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustNew), ZonesKnown: true, ScopeKnown: true}, nil)
	want := []string{ReadyOnline, ReadyTrusted, ReadyPrivate, ReadyKill, ReadyNetworks, ReadyScope, ReadySandbox}
	if len(r.Items) != len(want) {
		t.Fatalf("items %+v", r.Items)
	}
	for i, k := range want {
		if r.Items[i].Key != k {
			t.Fatalf("item %d = %s, want %s", i, r.Items[i].Key, k)
		}
	}
	got := items(r)
	if r.Ready || got[ReadyTrusted].State != ReadyStateBlocked || got[ReadyTrusted].Fix.Action != FixPromote ||
		got[ReadyTrusted].Fix.Permission != permGrantWiden || got[ReadyTrusted].Fix.Allowed {
		t.Fatalf("trusted %+v", got[ReadyTrusted])
	}
	if got[ReadyNetworks].State != ReadyStateBlocked || got[ReadyNetworks].Fix.Action != FixAddZone {
		t.Fatalf("networks %+v", got[ReadyNetworks])
	}
	if got[ReadyPrivate].State != ReadyStateUnknown || got[ReadyPrivate].Fix.HostLine != "SENSOR_ALLOW_PRIVATE_TARGETS=1" {
		t.Fatalf("private without a report %+v", got[ReadyPrivate])
	}
	if got[ReadyScope].State != ReadyStateNotApplicable {
		t.Fatalf("scope with no zone ranges %+v", got[ReadyScope])
	}
}

func TestBuildReadiness_AllClear(t *testing.T) {
	s := readySensor()
	s.LocalPolicy = &sensordom.LocalPolicyReport{State: "enforced", Summary: &sensordom.LocalPolicySummary{AllowPrivate: true}}
	in := ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustTrusted),
		Zones: []*scanzone.Zone{zoneOf(s, "10.0.0.0/16")}, ZonesKnown: true,
		ActiveScope: []*scopedom.Target{target(t, s, scopedom.TargetTypeCIDR, "10.0.0.0/8")}, ScopeKnown: true,
		ConfigKnown: true, ConfigChecks: []sensordom.ConfigCheck{{ID: "runtime.sandbox_network", Status: sensordom.CheckPass}}}
	r := BuildReadiness(in, func(string) bool { return true })
	if !r.Ready {
		t.Fatalf("not ready: %+v", r.Items)
	}
	for _, it := range r.Items {
		if it.State != ReadyStateOK {
			t.Errorf("%s = %s", it.Key, it.State)
		}
	}
}

func TestBuildReadiness_HostAndScopeStates(t *testing.T) {
	s := readySensor()
	s.LocalPolicy = &sensordom.LocalPolicyReport{State: "enforced", KillSwitch: true, Summary: &sensordom.LocalPolicySummary{AllowPrivate: false}}
	in := ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustTrusted),
		Zones: []*scanzone.Zone{zoneOf(s, "10.0.0.0/16", "192.168.4.0/24")}, ZonesKnown: true,
		PendingScope: []*scopedom.Target{target(t, s, scopedom.TargetTypeCIDR, "10.0.0.0/16")}, ScopeKnown: true,
		ConfigKnown: true, ConfigChecks: []sensordom.ConfigCheck{{ID: "runtime.sandbox_network", Status: sensordom.CheckWarn}}}
	got := items(BuildReadiness(in, func(p string) bool { return p == permScopeWrite || p == permZonesRead }))
	if got[ReadyPrivate].State != ReadyStateBlocked || got[ReadyKill].State != ReadyStateBlocked ||
		got[ReadyKill].Fix.HostLine != killSwitchHostLine || strings.Contains(got[ReadyKill].Fix.HostLine, "/etc/") {
		t.Fatalf("host items %+v %+v", got[ReadyPrivate], got[ReadyKill])
	}
	sc := got[ReadyScope]
	if sc.State != ReadyStateBlocked || sc.Count != 1 || sc.Fix.Patterns[0] != "192.168.4.0/24" || !sc.Fix.Allowed {
		t.Fatalf("scope %+v %+v", sc, sc.Fix)
	}
	if got[ReadySandbox].State != ReadyStateBlocked || got[ReadySandbox].Fix.Docs != HostRequirementsDocs {
		t.Fatalf("sandbox %+v", got[ReadySandbox])
	}

	// A caller who may write scope but not read zones gets the count, never
	// the zones' private ranges.
	noZones := items(BuildReadiness(in, func(p string) bool { return p == permScopeWrite }))[ReadyScope]
	if noZones.State != ReadyStateBlocked || noZones.Count != 1 || noZones.Fix == nil || !noZones.Fix.Allowed || len(noZones.Fix.Patterns) != 0 {
		t.Fatalf("scope without zones:read %+v %+v", noZones, noZones.Fix)
	}
	if b, err := json.Marshal(noZones); err != nil || strings.Contains(string(b), "192.168.4.0") {
		t.Fatalf("the answer leaks the zone range: %s %v", b, err)
	}

	// Only a pending entry left: waiting for someone else's approval.
	in.Zones = []*scanzone.Zone{zoneOf(s, "10.0.0.0/16")}
	if it := items(BuildReadiness(in, nil))[ReadyScope]; it.State != ReadyStateWaiting || it.Count != 1 || it.Fix != nil {
		t.Fatalf("waiting %+v", it)
	}
}

func TestBuildReadiness_InternetSensorNeedsNoNetworks(t *testing.T) {
	s := readySensor()
	g, _ := sensordom.NewGrantFromProfile(*s.TenantID, s.ID, sensordom.ProfileEASMExternal, nil)
	got := items(BuildReadiness(ReadinessInput{Sensor: s, Grant: g, ZonesKnown: true, ScopeKnown: true}, nil))
	for _, k := range []string{ReadyPrivate, ReadyNetworks, ReadyScope} {
		if got[k].State != ReadyStateNotApplicable {
			t.Errorf("%s = %s for an internet-only sensor", k, got[k].State)
		}
	}
}

func TestBuildReadiness_Online(t *testing.T) {
	s := readySensor()
	s.LastSeenAt = nil
	if it := items(BuildReadiness(ReadinessInput{Sensor: s}, nil))[ReadyOnline]; it.State != ReadyStateWaiting || it.Fix.Action != FixShowInstall {
		t.Fatalf("never seen %+v", it)
	}
	s = readySensor()
	s.Health = sensordom.SensorHealthOffline
	if it := items(BuildReadiness(ReadinessInput{Sensor: s}, nil))[ReadyOnline]; it.State != ReadyStateBlocked {
		t.Fatalf("offline %+v", it)
	}
	s = readySensor()
	s.Status = sensordom.SensorStatusDisabled
	if it := items(BuildReadiness(ReadinessInput{Sensor: s}, nil))[ReadyOnline]; it.State != ReadyStateBlocked || it.Fix != nil {
		t.Fatalf("disabled %+v", it)
	}
}

// A sensor without a local policy (the default install) reports whether its
// host lets it scan private addresses next to the policy summary, not in it.
// The item says what the host said; only a sensor that reports nothing is
// unknown.
func TestBuildReadiness_PrivateTargetsWithoutLocalPolicy(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name   string
		report *sensordom.LocalPolicyReport
		want   string
		fix    bool
	}{
		{"allowed", &sensordom.LocalPolicyReport{State: "absent", AllowPrivate: &yes}, ReadyStateOK, false},
		{"refused", &sensordom.LocalPolicyReport{State: "absent", AllowPrivate: &no}, ReadyStateBlocked, true},
		{"older sensor, not reported", &sensordom.LocalPolicyReport{State: "absent"}, ReadyStateUnknown, true},
		{"no report at all", nil, ReadyStateUnknown, true},
		// The sensor's own answer already joins the host switch and the
		// policy, so it wins over the policy's summary.
		{"policy allows, sensor refuses", &sensordom.LocalPolicyReport{State: "enforced", AllowPrivate: &no,
			Summary: &sensordom.LocalPolicySummary{AllowPrivate: true}}, ReadyStateBlocked, true},
		{"older sensor with a policy that allows", &sensordom.LocalPolicyReport{State: "enforced",
			Summary: &sensordom.LocalPolicySummary{AllowPrivate: true}}, ReadyStateOK, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := readySensor()
			s.LocalPolicy = c.report
			got := items(BuildReadiness(ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustTrusted),
				ZonesKnown: true, ScopeKnown: true}, nil))[ReadyPrivate]
			if got.State != c.want || (got.Fix != nil) != c.fix {
				t.Fatalf("private_targets = %s (fix %+v), want %s, fix %v", got.State, got.Fix, c.want, c.fix)
			}
			if c.fix && got.Fix.HostLine != privateHostLine {
				t.Fatalf("fix %+v", got.Fix)
			}
		})
	}
}

// Only a sensor that says it sees the host's consent file gets the command
// that creates it. Elsewhere (Compose, Kubernetes, an older sensor) the
// command would do nothing, so the list gives the environment line.
func TestBuildReadiness_PrivateHostLine(t *testing.T) {
	no := false
	for name, c := range map[string]struct {
		report *sensordom.LocalPolicyReport
		want   string
	}{
		"sees the host's file": {&sensordom.LocalPolicyReport{State: "absent", AllowPrivate: &no, AllowPrivateFile: true}, privateHostCommand},
		"does not see it":      {&sensordom.LocalPolicyReport{State: "absent", AllowPrivate: &no}, privateHostLine},
		"no report":            {nil, privateHostLine},
	} {
		s := readySensor()
		s.Version, s.LocalPolicy = "v0.45.0", c.report
		got := items(BuildReadiness(ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustTrusted), ZonesKnown: true, ScopeKnown: true}, nil))[ReadyPrivate]
		if got.Fix == nil || got.Fix.HostLine != c.want {
			t.Errorf("%s: fix %+v, want %q", name, got.Fix, c.want)
		}
	}
}

// A sensor that never called in has nothing to report yet: the host items
// wait for its first report instead of asking for a change on the host.
func TestBuildReadiness_HostItemsWaitForTheFirstReport(t *testing.T) {
	s := readySensor()
	s.LastSeenAt, s.Health = nil, sensordom.SensorHealthUnknown
	r := BuildReadiness(ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustNew), ZonesKnown: true, ScopeKnown: true, SeesHostInfo: true}, nil)
	got := items(r)
	for _, k := range []string{ReadyPrivate, ReadyKill, ReadySandbox} {
		if got[k].State != ReadyStateWaiting || got[k].Fix != nil {
			t.Errorf("%s = %s, fix %+v; want waiting without a fix", k, got[k].State, got[k].Fix)
		}
	}
	// Who may not see the host's setup is not told that it is awaited.
	v := items(BuildReadiness(ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustNew), ZonesKnown: true, ScopeKnown: true}, nil))
	if v[ReadySandbox].State != ReadyStateUnknown || v[ReadyPrivate].State != ReadyStateWaiting {
		t.Errorf("a viewer: sandbox %s, private %s; want unknown, waiting", v[ReadySandbox].State, v[ReadyPrivate].State)
	}
	if r.Ready {
		t.Error("ready before the first heartbeat")
	}
}

// An internal-network step is optional while no zone of the sensor holds a
// private range: the sensor runs every job it is given. The state and Ready
// stay as they were, only the mark differs.
func TestBuildReadiness_OptionalInternalSteps(t *testing.T) {
	no := false
	for _, c := range []struct {
		name              string
		zones             []string
		private, networks bool
		networksState     string
	}{
		{"no zone", nil, true, true, ReadyStateBlocked},
		{"public zone only", []string{"203.0.113.0/24"}, true, false, ReadyStateOK},
		{"zone with private ranges", []string{"10.0.0.0/16"}, false, false, ReadyStateOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := readySensor()
			s.LocalPolicy = &sensordom.LocalPolicyReport{State: "absent", AllowPrivate: &no}
			in := ReadinessInput{Sensor: s, Grant: internalGrant(s, sensordom.TrustTrusted), ZonesKnown: true, ScopeKnown: true}
			if c.zones != nil {
				in.Zones = []*scanzone.Zone{zoneOf(s, c.zones...)}
			}
			r := BuildReadiness(in, nil)
			got := items(r)
			p, n := got[ReadyPrivate], got[ReadyNetworks]
			if p.State != ReadyStateBlocked || n.State != c.networksState || r.Ready {
				t.Fatalf("private %s, networks %s, ready %v", p.State, n.State, r.Ready)
			}
			if p.Optional != c.private || n.Optional != c.networks {
				t.Fatalf("optional: private %v networks %v, want %v %v", p.Optional, n.Optional, c.private, c.networks)
			}
			for _, it := range r.Items {
				if it.Optional && it.Key != ReadyPrivate && it.Key != ReadyNetworks {
					t.Errorf("%s marked optional", it.Key)
				}
			}
		})
	}
}
