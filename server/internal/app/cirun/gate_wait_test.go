package cirun

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// waitQueue holds unfinished uploads and counts the queries made.
type waitQueue struct {
	UploadQueue
	queries atomic.Int32
	mu      sync.Mutex
	done    map[ingestjob.SourceKey]bool
	jobs    map[shared.ID]*ingestjob.Job
	// fail is how many of the next shared queries fail.
	fail atomic.Int32
	// panics is how many of the next shared queries panic.
	panics atomic.Int32
}

func newWaitQueue() *waitQueue {
	return &waitQueue{done: map[ingestjob.SourceKey]bool{}, jobs: map[shared.ID]*ingestjob.Job{}}
}

func (q *waitQueue) finished(k ingestjob.SourceKey) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.done[k]
}

func (q *waitQueue) finish(k ingestjob.SourceKey) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.done[k] = true
}

func (q *waitQueue) SourceState(_ context.Context, tenantID shared.ID, _ ingestjob.Kind, ref string) (int, []string, error) {
	q.queries.Add(1)
	if q.finished(ingestjob.SourceKey{TenantID: tenantID, SourceRef: ref}) {
		return 0, nil, nil
	}
	return 1, nil, nil
}

func (q *waitQueue) Unfinished(_ context.Context, _ ingestjob.Kind, sources []ingestjob.SourceKey) ([]ingestjob.Unfinished, error) {
	q.queries.Add(1)
	if q.panics.Add(-1) >= 0 {
		panic("query panicked")
	}
	if q.fail.Add(-1) >= 0 {
		return nil, errors.New("query failed")
	}
	var out []ingestjob.Unfinished
	for _, k := range sources {
		if !q.finished(k) {
			out = append(out, ingestjob.Unfinished{Source: k, ID: shared.NewID()})
		}
	}
	return out, nil
}

func (q *waitQueue) Get(_ context.Context, _, id shared.ID, _ ingestjob.Kind) (*ingestjob.Job, error) {
	q.queries.Add(1)
	if j := q.jobs[id]; j != nil {
		return j, nil
	}
	return nil, shared.ErrNotFound
}

func (q *waitQueue) Wait(ctx context.Context, tenantID, id shared.ID, kind ingestjob.Kind, wait time.Duration) (*ingestjob.Job, error) {
	select {
	case <-time.After(wait):
	case <-ctx.Done():
	}
	return q.Get(ctx, tenantID, id, kind)
}

func waitService(q UploadQueue, wait time.Duration) *Service {
	s := NewService(Deps{}, Config{GateUploadWait: wait}, nil)
	s.SetUploadQueue(q, nil)
	return s
}

func waitRun(tenant shared.ID) *cirun.Run { return &cirun.Run{ID: shared.NewID(), TenantID: tenant} }

// startWaiters starts one verdict wait per run and returns how many were
// answered at once.
func startWaiters(ctx context.Context, s *Service, runs []*cirun.Run, wg *sync.WaitGroup) *atomic.Int32 {
	var refused atomic.Int32
	for _, run := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			_, err := s.waitForUploads(ctx, run)
			if errors.Is(err, ErrUploadsPending) && time.Since(start) < 500*time.Millisecond {
				refused.Add(1)
			}
		}()
	}
	return &refused
}

// runsOf makes n runs of each of the organizations.
func runsOf(orgs, n int) []*cirun.Run {
	var runs []*cirun.Run
	for range orgs {
		tenant := shared.NewID()
		for range n {
			runs = append(runs, waitRun(tenant))
		}
	}
	return runs
}

func TestGateWait_OneQueryLoopForManyWaiters(t *testing.T) {
	q := newWaitQueue()
	s := waitService(q, 2*time.Second)
	var wg sync.WaitGroup
	refused := startWaiters(context.Background(), s, runsOf(10, 100), &wg)
	time.Sleep(700 * time.Millisecond)
	q.queries.Store(0)
	time.Sleep(time.Second)
	perSecond := q.queries.Load()
	if n := refused.Load(); n != 800 {
		t.Errorf("answered at once: %d of 1000, want 800", n)
	}
	if perSecond > 5 {
		t.Errorf("%d queries in one second, want at most 5", perSecond)
	}
	wg.Wait()
}

func TestEvaluate_SecondWaiterOfARunAnswersAtOnce(t *testing.T) {
	q := newWaitQueue()
	s := waitService(q, 2*time.Second)
	run := waitRun(shared.NewID())
	first := make(chan error, 1)
	go func() {
		_, err := s.waitForUploads(context.Background(), run)
		first <- err
	}()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	_, err := s.waitForUploads(context.Background(), run)
	if !errors.Is(err, ErrUploadsPending) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("second waiter: %v after %s, want still processing at once", err, time.Since(start))
	}
	q.finish(ingestjob.SourceKey{TenantID: run.TenantID, SourceRef: run.ID.String()})
	if err := <-first; err != nil {
		t.Fatalf("first waiter: %v", err)
	}
}

func TestEvaluate_WaitersNeverExceedTheirShare(t *testing.T) {
	q := newWaitQueue()
	s := waitService(q, 1500*time.Millisecond)
	var wg sync.WaitGroup
	one := startWaiters(context.Background(), s, runsOf(1, 60), &wg)
	time.Sleep(700 * time.Millisecond)
	if n := one.Load(); n != 10 {
		t.Errorf("one organization: %d of 60 answered at once, want 10", n)
	}
	// Four more organizations of 50 fill the server (200); the rest wait not.
	rest := startWaiters(context.Background(), s, runsOf(4, 50), &wg)
	time.Sleep(700 * time.Millisecond)
	if n := rest.Load(); n != 50 {
		t.Errorf("server: %d of 200 more answered at once, want 50", n)
	}
	wg.Wait()
}

func TestUploadStatus_OverShareAnswersAtOnce(t *testing.T) {
	q := newWaitQueue()
	s := waitService(q, 1500*time.Millisecond)
	run := waitRun(shared.NewID())
	job := ingestjob.NewUploadJob(shared.NewID(), run.TenantID, ingestjob.KindCIResults, run.ID.String(), "", "", nil, nil)
	q.jobs[job.ID()] = job
	go func() { _, _ = s.waitForUploads(context.Background(), run) }()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	rec, err := s.UploadStatus(context.Background(), run, job.ID(), 5*time.Second)
	if err != nil || rec == nil || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("got %v, %v after %s, want the current status at once", rec, err, time.Since(start))
	}
}

// A finished run of another organization does not end this run's wait.
func TestGateWait_TenantSeesOnlyItsRun(t *testing.T) {
	q := newWaitQueue()
	s := waitService(q, 2*time.Second)
	run := waitRun(shared.NewID())
	q.finish(ingestjob.SourceKey{TenantID: shared.NewID(), SourceRef: run.ID.String()})
	if _, err := s.waitForUploads(context.Background(), run); !errors.Is(err, ErrUploadsPending) {
		t.Fatalf("got %v, want still processing", err)
	}
}

// A failed query of the shared loop fails nobody: it is asked again.
func TestGateWait_FailedQueryIsAskedAgain(t *testing.T) {
	q := newWaitQueue()
	q.fail.Store(1)
	s := waitService(q, 2*time.Second)
	run := waitRun(shared.NewID())
	source := ingestjob.SourceKey{TenantID: run.TenantID, SourceRef: run.ID.String()}
	go func() {
		time.Sleep(400 * time.Millisecond) // after the failed query
		q.finish(source)
	}()
	if _, err := s.waitForUploads(context.Background(), run); err != nil {
		t.Fatalf("got %v, want the verdict", err)
	}
}

// A panic in the shared query does not stop the process or the loop: the
// query is asked again and the waiting call is answered.
func TestGateWait_PanickingQueryIsAskedAgain(t *testing.T) {
	q := newWaitQueue()
	q.panics.Store(1)
	s := waitService(q, 2*time.Second)
	run := waitRun(shared.NewID())
	source := ingestjob.SourceKey{TenantID: run.TenantID, SourceRef: run.ID.String()}
	go func() {
		time.Sleep(400 * time.Millisecond) // after the panicked query
		q.finish(source)
	}()
	if _, err := s.waitForUploads(context.Background(), run); err != nil {
		t.Fatalf("got %v, want the verdict", err)
	}
	// The next call is answered too.
	next := waitRun(run.TenantID)
	q.finish(ingestjob.SourceKey{TenantID: next.TenantID, SourceRef: next.ID.String()})
	if _, err := s.waitForUploads(context.Background(), next); err != nil {
		t.Fatalf("after the panic: %v", err)
	}
}
