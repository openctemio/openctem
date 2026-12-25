package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type recordingPriorityProcessor struct {
	claimed    []int // answers of ProcessQueue, in turn
	checked    int   // findings each pass finished
	err        error // error of every pass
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
	return scoring.QueueResult{Claimed: n, Checked: p.checked}, p.err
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

// One organization gets at most 50 of the 200 assets of a claim. When it is
// the only one, a run still goes on until its queue is empty or the time is up.
func TestFindingPriorityController_OneOrganizationUsesTheWholeRun(t *testing.T) {
	failed := errors.New("one asset failed")
	for name, tc := range map[string]struct {
		claimed []int
		checked int
		err     error
		want    int
	}{
		"a long queue":                 {claimed: []int{50, 50, 50, 12}, checked: 900, want: 4},
		"exactly one share":            {claimed: []int{50}, checked: 900, want: 2},
		"a short queue":                {claimed: []int{12}, checked: 900, want: 1},
		"one asset of a claim failed":  {claimed: []int{50, 12}, checked: 900, err: failed, want: 2},
		"every asset of a claim fails": {claimed: []int{50, 50, 50}, err: failed, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			p := &recordingPriorityProcessor{claimed: tc.claimed, checked: tc.checked, err: tc.err}
			_, err := NewFindingPriorityController(p, 10*time.Second, 200, 50).Reconcile(context.Background())
			if !errors.Is(err, tc.err) {
				t.Errorf("error %v, want %v", err, tc.err)
			}
			if len(p.startUntil) != tc.want {
				t.Errorf("%d claims, want %d", len(p.startUntil), tc.want)
			}
		})
	}
}
