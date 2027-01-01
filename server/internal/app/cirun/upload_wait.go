package cirun

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Calls that wait for uploads (a verdict, or an upload's status) share one
// query loop per server. Waiting is bounded: one call per run, so many per
// organization and per server; a call over a bound is answered at once.
const (
	maxWaitingPerOrg = 50
	maxWaiting       = 200
	// uploadQueryTimeout bounds one query of the shared loop.
	uploadQueryTimeout = 5 * time.Second
)

// uploadWaitTask names the shared loop in the panic log and metric.
const uploadWaitTask = "cirun_upload_wait"

// uploadWaitStep is how often the shared loop reads the uploads' state.
var uploadWaitStep = 250 * time.Millisecond

// uploadWaiter is one waiting call.
type uploadWaiter struct {
	source ingestjob.SourceKey
	// job is the upload waited for; zero: every upload of the run.
	job  shared.ID
	done chan struct{}
}

type uploadWaits struct {
	mu      sync.Mutex
	waiting map[ingestjob.SourceKey]*uploadWaiter
	perOrg  map[shared.ID]int
	looping bool
	log     *logger.Logger
}

func newUploadWaits(log *logger.Logger) *uploadWaits {
	return &uploadWaits{log: log, waiting: map[ingestjob.SourceKey]*uploadWaiter{}, perOrg: map[shared.ID]int{}}
}

// join adds a waiting call, or reports false when a bound is reached.
func (u *uploadWaits) join(ctx context.Context, q UploadQueue, source ingestjob.SourceKey, job shared.ID) (*uploadWaiter, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.waiting[source] != nil || u.perOrg[source.TenantID] >= maxWaitingPerOrg || len(u.waiting) >= maxWaiting {
		return nil, false
	}
	w := &uploadWaiter{source: source, job: job, done: make(chan struct{})}
	u.waiting[source] = w
	u.perOrg[source.TenantID]++
	if !u.looping {
		u.looping = true
		// The loop serves every waiting call: it outlives this one.
		base := context.WithoutCancel(ctx)
		safego.Go(u.log, uploadWaitTask, func() { u.loop(base, q) })
	}
	return w, true
}

// leave removes the waiting call (once).
func (u *uploadWaits) leave(w *uploadWaiter) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.remove(w)
}

// remove is leave with u.mu held.
func (u *uploadWaits) remove(w *uploadWaiter) {
	if u.waiting[w.source] != w {
		return
	}
	delete(u.waiting, w.source)
	if u.perOrg[w.source.TenantID]--; u.perOrg[w.source.TenantID] == 0 {
		delete(u.perOrg, w.source.TenantID)
	}
}

// loop reads the state of everything waited for in one query per step, and
// ends when nothing waits. A failed or panicking step fails no call: it is
// asked again at the next step, and each call ends at its own deadline.
func (u *uploadWaits) loop(base context.Context, q UploadQueue) {
	ended := false
	defer func() {
		// Left any other way, the next call must start a new loop.
		if !ended {
			u.mu.Lock()
			u.looping = false
			u.mu.Unlock()
		}
	}()
	t := time.NewTicker(uploadWaitStep)
	defer t.Stop()
	failing := false
	for range t.C {
		// One log line per streak of failures.
		log := u.log
		if failing {
			log = nil
		}
		var err error
		if safego.Run(log, uploadWaitTask, func() { ended, err = u.step(base, q) }) != nil {
			failing = true
			continue
		}
		if ended {
			return
		}
		if err != nil && !failing {
			u.log.Warn("could not read the uploads waited for", "error", err)
		}
		failing = err != nil
	}
}

// step asks once for everything waited for and wakes the calls whose uploads
// are finished. ended: nothing waits, and the loop is marked as stopped.
func (u *uploadWaits) step(base context.Context, q UploadQueue) (ended bool, err error) {
	asked, sources := u.snapshot()
	if len(asked) == 0 {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(base, uploadQueryTimeout)
	defer cancel()
	open, err := q.Unfinished(ctx, ingestjob.KindCIResults, sources)
	if err != nil {
		return false, err
	}
	u.wake(asked, open)
	return false, nil
}

// snapshot lists the waiting calls; with none, it marks the loop as stopped
// in the same critical section, so no call can join a loop that is ending.
func (u *uploadWaits) snapshot() ([]*uploadWaiter, []ingestjob.SourceKey) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.waiting) == 0 {
		u.looping = false
		return nil, nil
	}
	asked := make([]*uploadWaiter, 0, len(u.waiting))
	sources := make([]ingestjob.SourceKey, 0, len(u.waiting))
	for k, w := range u.waiting {
		asked, sources = append(asked, w), append(sources, k)
	}
	return asked, sources
}

// wake ends the wait of the asked calls with nothing left open.
func (u *uploadWaits) wake(asked []*uploadWaiter, open []ingestjob.Unfinished) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, w := range asked {
		stillOpen := slices.ContainsFunc(open, func(o ingestjob.Unfinished) bool {
			return o.Source == w.source && (w.job.IsZero() || o.ID == w.job)
		})
		// A call that already left is not in the map any more.
		if stillOpen || u.waiting[w.source] != w {
			continue
		}
		u.remove(w)
		close(w.done)
	}
}
