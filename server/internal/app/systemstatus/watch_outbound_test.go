package systemstatus

import (
	"strings"
	"testing"
	"time"
)

// A hold on outbound connections is told once per stored version, however many
// replicas and runs see it.
func TestWatcherTellsAHoldOnOutboundConnectionsOnce(t *testing.T) {
	b := newBench(t)
	var hold *Outbound
	b.deps.Outbound = func() *Outbound { return hold }
	b.start()
	first := b.w
	b.start()
	second := b.w
	run := func(want int, why string) {
		t.Helper()
		for _, w := range []*Watcher{first, second} {
			b.w = w
			b.after(48 * time.Hour)
		}
		b.told(want, why)
	}

	run(0, "nothing is on hold")
	hold = &Outbound{State: "not_read_yet"}
	run(0, "a server that just started is not a fault yet")
	hold = &Outbound{State: "passwords_unreadable", Version: 3, HeldClasses: []string{"ai"}}
	run(1, "one notice for this value")
	if s := b.n.subjects[0]; !strings.Contains(s, "Outbound connections") {
		t.Fatalf("subject = %q", s)
	}
	hold = nil
	run(1, "the hold ended")
	hold = &Outbound{State: "invalid", Version: 4}
	run(2, "another stored value")
}

func TestSnapshotCarriesTheHold(t *testing.T) {
	b := newBench(t)
	b.deps.Outbound = func() *Outbound { return &Outbound{State: "invalid", Version: 2} }
	s := New(b.cfg, b.deps).Collect(t.Context())
	if s.Outbound == nil || s.Outbound.State != "invalid" || s.Level != LevelWarning {
		t.Fatalf("outbound = %+v, level = %d", s.Outbound, s.Level)
	}
}
