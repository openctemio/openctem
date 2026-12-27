package aitriage

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// told records what the pages are told, and what the run was at that moment.
type told struct {
	mu     sync.Mutex
	run    *memRun
	events []any
	states []aitriagedom.TriageStatus
}

func (b *told) BroadcastTriage(channel string, data any, _ string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.run != nil && channel == "triage:"+b.run.Finding.String() {
		b.events = append(b.events, data)
		b.states = append(b.states, b.run.row.Status())
	}
}

func (b *told) last() (any, aitriagedom.TriageStatus, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) == 0 {
		return nil, "", 0
	}
	return b.events[len(b.events)-1], b.states[len(b.states)-1], len(b.events)
}

// only is what an event says: that something changed, and about which finding.
func only(finding shared.ID) map[string]any {
	return map[string]any{"type": "ai.changed", "id": finding.String()}
}

// docs/specs/ai-work-queue.md: a run that goes back to the line says so, or the
// page keeps showing that it is being asked.
func TestQueueWorker_BackInLineIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		b := &told{}
		r.svc.SetTriageBroadcaster(b)
		r.rights.err = errors.New("rights not read")
		b.run = r.press(aitriagedom.LanePress, shared.NewID())
		w := r.replica(t.Context())
		r.until(time.Minute, func() bool {
			_, _, n := b.last()
			return n > 0
		})
		event, state, _ := b.last()
		require.Equal(t, only(b.run.Finding), event)
		require.Equal(t, aitriagedom.TriageStatusPending, state, "told before it went back")
		w.Stop()
	})
}

// The same for a run whose worker died.
func TestQueueWorker_DeadRunBackIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		b := &told{}
		r.svc.SetTriageBroadcaster(b)
		b.run = r.press(aitriagedom.LanePress, shared.NewID())
		claimed, err := r.q.Claim(t.Context(), "platform", 1)
		require.NoError(t, err)
		require.Len(t, claimed, 1)
		time.Sleep(aitriagedom.ClaimLease + time.Second)
		NewQueueWorker(r.svc, r.q, r.svc.logger).keepUp(t.Context())
		event, state, n := b.last()
		require.Equal(t, 1, n)
		require.Equal(t, only(b.run.Finding), event)
		require.Equal(t, aitriagedom.TriageStatusPending, state)
	})
}

// No state, model or error travels on the channel: the page reads them with the
// reader's rights.
func TestQueueWorker_EventsCarryNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, takes: time.Second})
		b := &told{}
		r.svc.SetTriageBroadcaster(b)
		b.run = r.press(aitriagedom.LanePress, shared.NewID())
		w := r.replica(t.Context())
		r.until(time.Minute, r.settled)
		w.Stop()
		require.NotEmpty(t, b.events)
		for _, e := range b.events {
			require.Equal(t, only(b.run.Finding), e)
		}
	})
}
