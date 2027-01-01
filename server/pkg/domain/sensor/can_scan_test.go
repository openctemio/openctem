package sensor

import (
	"testing"
	"time"
)

// The Sensors page says a zone is covered only by a sensor that can really
// take and run a scan now (sensors-page spec).
func TestSensorCanScan(t *testing.T) {
	online := func() *Sensor { return daemon(ago(10 * time.Second)) }
	trusted := func() *Grant {
		return &Grant{TrustLevel: TrustTrusted, JobTypes: []string{"scan"}, TierCeiling: TierActive,
			TargetNetwork: TargetNetworkAny}
	}
	with := func(edit func(*Sensor)) func() *Sensor {
		return func() *Sensor { s := online(); edit(s); return s }
	}
	grant := func(edit func(*Grant)) *Grant { g := trusted(); edit(g); return g }
	stopped := func(s *Sensor) {
		s.LocalStore = &LocalStoreReport{StopClaiming: true, DiskLevel: LocalDiskOK, ReportedAt: s.LastSeenAt}
	}
	cases := []struct {
		name   string
		sensor func() *Sensor
		grant  *Grant
		want   bool
	}{
		{"online and trusted", online, trusted(), true},
		{"no grant on record", online, nil, true},
		{"late still takes work", func() *Sensor { return daemon(ago(100 * time.Second)) }, trusted(), true},
		{"stale", func() *Sensor { return daemon(ago(4 * time.Minute)) }, trusted(), false},
		{"lost", func() *Sensor { return daemon(ago(48 * time.Hour)) }, trusted(), false},
		{"paused by a person", with(func(s *Sensor) { s.Status = SensorStatusDisabled }), trusted(), false},
		{"CI sensor", with(func(s *Sensor) { s.ExecutionMode = ExecutionModeStandalone }), trusted(), false},
		{"identity on two hosts", with(func(s *Sensor) { s.IdentityClonedAt = ago(time.Hour) }), trusted(), false},
		{"disk full", with(stopped), trusted(), false},
		{"stopped on the host", with(func(s *Sensor) {
			s.LocalPolicy = &LocalPolicyReport{KillSwitch: true}
		}), trusted(), false},
		{"required local policy missing", with(func(s *Sensor) {
			s.LocalPolicy = &LocalPolicyReport{State: LocalPolicyAbsent, Required: true}
		}), trusted(), false},
		{"new: passive work only", online, grant(func(g *Grant) { g.TrustLevel = TrustNew }), false},
		{"passive ceiling", online, grant(func(g *Grant) { g.TierCeiling = TierPassive }), false},
		{"no network targets", online, grant(func(g *Grant) { g.TargetNetwork = TargetNetworkNone }), false},
		{"collects only", online, grant(func(g *Grant) { g.JobTypes = []string{"collect"} }), false},
		{"no job type limit", online, grant(func(g *Grant) { g.JobTypes = nil }), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.sensor().CanScan(testNow, c.grant); got != c.want {
				t.Fatalf("CanScan = %v, want %v", got, c.want)
			}
		})
	}
}
