package controller

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type recordingPriorityProcessor struct {
	claimed    []int // answers of ProcessQueue, in turn
	startUntil []time.Time
	deadline   time.Time
}

func (p *recordingPriorityProcessor) ProcessQueue(ctx context.Context, _, _ int, startUntil time.Time) (scoring.QueueResult, error) {
	p.deadline, _ = ctx.Deadline()
	n := 0
	if len(p.startUntil) < len(p.claimed) {
		n = p.claimed[len(p.startUntil)]
	}
	p.startUntil = append(p.startUntil, startUntil)
	return scoring.QueueResult{Claimed: n}, nil
}

func (*recordingPriorityProcessor) QueueStats(context.Context) (scoring.QueueStats, error) {
	return scoring.QueueStats{}, nil
}

func (*recordingPriorityProcessor) EnqueueReconcile(context.Context, time.Duration) (int64, error) {
	return 0, nil
}

// A pass starts assets for three quarters of the interval, and the asset it
// started last has the rest of the run limit to finish. With the interval as
// the limit, an asset that takes longer than a tick never finished.
func TestFindingPriorityController_TimeToFinishTheLastAsset(t *testing.T) {
	p := &recordingPriorityProcessor{claimed: []int{200, 3}}
	c := NewFindingPriorityController(p, 10*time.Second, 200, 50)
	before := time.Now()
	NewManager(&ManagerConfig{Logger: logger.NewNop()}).reconcileOnce(context.Background(), c)
	if len(p.startUntil) != 2 {
		t.Fatalf("%d passes, want 2: a full claim, then the rest", len(p.startUntil))
	}
	if !p.startUntil[0].Equal(p.startUntil[1]) {
		t.Errorf("the second pass got new time to start assets: %v, then %v", p.startUntil[0], p.startUntil[1])
	}
	if start := p.startUntil[0].Sub(before); start < 7*time.Second || start > 8*time.Second {
		t.Errorf("starts assets for %v, want 7.5 s", start)
	}
	if finish := p.deadline.Sub(p.startUntil[1]); finish < 50*time.Second {
		t.Errorf("the last asset has %v to finish, want at least 50 s", finish)
	}
}
