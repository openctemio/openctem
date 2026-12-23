package sensor

import (
	"testing"
	"time"
)

func TestAssessHealth_WorkRefused(t *testing.T) {
	now := time.Now()
	at := func(ago time.Duration) *Sensor {
		seen, due := now.Add(-ago), now.Add(-ago).Add(30*time.Second)
		return &Sensor{Status: SensorStatusActive, Health: SensorHealthError, LastSeenAt: &seen, HeartbeatDueAt: &due,
			HeartbeatInterval: 30 * time.Second, Protocol: &ProtocolInfo{Version: 2, Binding: BindingV2, FallbackReason: FallbackIdentityRefused}}
	}
	got := at(5*time.Second).AssessHealth(now, DefaultHealthPolicy())
	if got.State != StateRefused || got.State.TakesJobs() {
		t.Errorf("state %s, takes jobs %t; want refused, false", got.State, got.State.TakesJobs())
	}
	n := 0
	for _, r := range got.Reasons {
		switch r.Code {
		case ReasonWorkRefused:
			n++
			if r.Severity != SeverityCritical {
				t.Errorf("severity %s", r.Severity)
			}
		case ReasonErrorReported:
			t.Error("the same problem is reported twice")
		}
	}
	if n != 1 {
		t.Errorf("%d work_refused reasons, want 1", n)
	}
	if st := at(2*time.Hour).AssessHealth(now, DefaultHealthPolicy()).State; st != StateOffline {
		t.Errorf("silent for 2 h: %s, want offline", st)
	}
	// An error of another kind stays what it was.
	other := at(5 * time.Second)
	other.Protocol.FallbackReason = "shared_sensor"
	if st := other.AssessHealth(now, DefaultHealthPolicy()).State; st != StateDegraded {
		t.Errorf("another error: %s, want degraded", st)
	}
}
