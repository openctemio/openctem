package sensor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func display(s *Sensor) (DisplayState, TopReason) {
	p := testPolicy()
	return s.Display(s.AssessHealth(testNow, p), testNow, p)
}

// Four states and one reason (sensors-page spec): what every screen, the API
// and the assistant tools say about a sensor.
func TestSensorDisplay(t *testing.T) {
	online := func() *Sensor { return daemon(ago(10 * time.Second)) }
	expired := testNow.Add(-time.Hour)
	withLoad := func(level string, seconds int64, at time.Duration) *Sensor {
		s := online()
		s.Load = LoadReport{ReportedAt: ago(at), Resources: &ReportedResources{
			Pressure: &ReportedPressure{Level: level, LevelSeconds: seconds}}}
		return s
	}
	cases := []struct {
		name   string
		sensor func() *Sensor
		state  DisplayState
		reason TopReason
	}{
		{"heartbeating, nothing wrong", online, DisplayWorking, ""},
		{"CI sensor between two runs", func() *Sensor {
			s := daemon(ago(time.Hour))
			s.ExecutionMode = ExecutionModeStandalone
			return s
		}, DisplayWorking, TopReasonCIIdle},
		{"late heartbeat", func() *Sensor { return daemon(ago(100 * time.Second)) },
			DisplayNeedsAttention, TopReason(ReasonHeartbeatLate)},
		{"stale heartbeat takes no new work", func() *Sensor { return daemon(ago(4 * time.Minute)) },
			DisplayNeedsAttention, TopReasonHeartbeatStale},
		{"degraded: the critical reason wins over the warning", func() *Sensor {
			s := online()
			s.Outbox = &OutboxStats{PendingCount: 5, OldestAgeSeconds: 7200, DeadLetterCount: 1}
			return s
		}, DisplayNeedsAttention, TopReason(ReasonOutboxDeadLetters)},
		{"too old outranks its own results waiting to upload", func() *Sensor {
			s := online()
			s.Version = "v0.3.0"
			s.Outbox = &OutboxStats{PendingCount: 1240, OldestAgeSeconds: 7200}
			return s
		}, DisplayNeedsAttention, TopReason(ReasonVersionUnsupported)},
		{"key used on two hosts outranks everything", func() *Sensor {
			s := online()
			s.Version = "v0.3.0"
			s.IdentityClonedAt = ago(time.Hour)
			return s
		}, DisplayNeedsAttention, TopReason(ReasonIdentityCloned)},
		{"host overloaded for ten minutes", func() *Sensor { return withLoad(PressureOverloaded, 600, time.Second) },
			DisplayNeedsAttention, TopReasonOverloaded},
		{"overloaded only briefly", func() *Sensor { return withLoad(PressureOverloaded, 599, time.Second) }, DisplayWorking, ""},
		{"an old load report says nothing", func() *Sensor { return withLoad(PressureOverloaded, 900, time.Hour) }, DisplayWorking, ""},
		{"stopped on its host", func() *Sensor {
			s := online()
			s.LocalPolicy = &LocalPolicyReport{State: LocalPolicyEnforced, KillSwitch: true}
			return s
		}, DisplayPaused, TopReasonPausedOnHost},
		{"requires a local policy and has none: network jobs refused", func() *Sensor {
			s := online()
			s.LocalPolicy = &LocalPolicyReport{State: LocalPolicyAbsent, Required: true}
			return s
		}, DisplayNeedsAttention, TopReason("no_local_policy")},
		{"no local policy and none required", func() *Sensor {
			s := online()
			s.LocalPolicy = &LocalPolicyReport{State: LocalPolicyAbsent}
			return s
		}, DisplayWorking, ""},
		{"offline", func() *Sensor { return daemon(ago(48 * time.Hour)) }, DisplayOffline, ""},
		{"offline because its key expired", func() *Sensor {
			s := daemon(ago(48 * time.Hour))
			s.InlineKeyExpiresAt = &expired
			return s
		}, DisplayOffline, TopReason(ReasonKeyExpired)},
		{"added a minute ago, not heard yet", func() *Sensor {
			s := daemon(nil)
			s.CreatedAt = testNow.Add(-time.Minute)
			return s
		}, DisplayConnecting, ""},
		{"added an hour ago, never heard", func() *Sensor {
			s := daemon(nil)
			s.CreatedAt = testNow.Add(-time.Hour)
			return s
		}, DisplayOffline, TopReasonNeverConnected},
		{"disabled, whatever else is wrong", func() *Sensor {
			s := daemon(ago(48 * time.Hour))
			s.Status = SensorStatusDisabled
			return s
		}, DisplayPaused, ""},
		{"revoked", func() *Sensor {
			s := online()
			s.Status = SensorStatusRevoked
			return s
		}, DisplayRemoved, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state, reason := display(tc.sensor())
			if state != tc.state || reason != tc.reason {
				t.Errorf("got (%q, %q), want (%q, %q)", state, reason, tc.state, tc.reason)
			}
		})
	}
}

// A new health reason code must take a place in the order, or a sensor with
// only that problem would show no reason.
func TestSensorDisplayOrdersEveryReasonCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			v, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			if id, ok := v.Type.(*ast.Ident); !ok || id.Name != "HealthReasonCode" {
				return true
			}
			for _, value := range v.Values {
				lit, ok := value.(*ast.BasicLit)
				if !ok {
					continue
				}
				code, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				found++
				if !slices.Contains(topReasonOrder, TopReason(code)) {
					t.Errorf("reason code %q has no place in topReasonOrder", code)
				}
			}
			return true
		})
	}
	if found < 20 {
		t.Fatalf("found only %d reason codes: the test no longer reads them", found)
	}
}
