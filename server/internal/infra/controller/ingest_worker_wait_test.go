package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
)

// liveQueue is a queue jobs arrive in while a round runs. The claim that takes
// a job is slower than one that finds nothing, as in the database.
type liveQueue struct {
	stubQueue
	lock    sync.Mutex
	pending []*ingestjob.Job
	claims  int
	failOn  int // this claim returns an error
}

func (q *liveQueue) add(j *ingestjob.Job) {
	q.lock.Lock()
	defer q.lock.Unlock()
	q.pending = append(q.pending, j)
}

func (q *liveQueue) count() int {
	q.lock.Lock()
	defer q.lock.Unlock()
	return q.claims
}

func (q *liveQueue) ClaimBatch(context.Context, string, int) ([]*ingestjob.Job, error) {
	q.lock.Lock()
	q.claims++
	if q.claims == q.failOn {
		q.lock.Unlock()
		return nil, errors.New("claim failed")
	}
	var out []*ingestjob.Job
	if len(q.pending) > 0 {
		out, q.pending = q.pending[:1], q.pending[1:]
	}
	q.lock.Unlock()
	if out != nil {
		time.Sleep(20 * time.Millisecond)
	}
	return out, nil
}

type round struct {
	n   int
	err error
}

func runRound(ctx context.Context, c *IngestWorkerController) <-chan round {
	done := make(chan round, 1)
	go func() {
		n, err := c.Reconcile(ctx)
		done <- round{n, err}
	}()
	return done
}

func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out: %s", what)
		panic("unreachable")
	}
}

// blockedLong is a processor whose job "long" runs until release is closed or
// its context ends; every other job runs at once.
func blockedLong(long *ingestjob.Job, started chan<- struct{}, release <-chan struct{}, other func(context.Context, *ingestjob.Job) ([]byte, error)) funcProcessor {
	return func(ctx context.Context, j *ingestjob.Job) ([]byte, error) {
		if j.ID() != long.ID() {
			return other(ctx, j)
		}
		close(started)
		select {
		case <-release:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func TestIngestWorker_ALongImportDoesNotMakeOthersWait(t *testing.T) {
	long, short := newJob(t), newJob(t)
	q := &liveQueue{pending: []*ingestjob.Job{long}}
	started, release, shortDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	p := blockedLong(long, started, release, func(context.Context, *ingestjob.Job) ([]byte, error) {
		close(shortDone)
		return nil, nil
	})
	c := NewIngestWorkerController(q, p, &IngestWorkerControllerConfig{Workers: 4, Interval: 10 * time.Millisecond})
	done := runRound(context.Background(), c)

	within(t, started, "the long job starts")
	time.Sleep(50 * time.Millisecond) // the queue is found empty
	q.add(short)
	select {
	case <-shortDone:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the short job waited for the long one")
	}
	close(release)
	if r := within(t, done, "the round ends"); r.n != 2 || r.err != nil {
		t.Fatalf("round = %+v, want 2 jobs", r)
	}
}

func TestIngestWorker_AnEmptyQueueEndsTheRoundWithoutAWait(t *testing.T) {
	q := &liveQueue{}
	c := NewIngestWorkerController(q, &stubProcessor{}, &IngestWorkerControllerConfig{Workers: 4, Interval: time.Hour})
	if r := within(t, runRound(context.Background(), c), "an empty round ends"); r.n != 0 || r.err != nil {
		t.Fatalf("round = %+v", r)
	}
	if got := q.count(); got != 4 {
		t.Fatalf("claims = %d, want one per worker", got)
	}
}

// Waiting workers ask once an interval, not in a loop, and leave when the last
// busy one has nothing more to do, without sitting out the interval.
func TestIngestWorker_WaitingWorkersDoNotSpinAndLeaveWithTheLast(t *testing.T) {
	for name, interval := range map[string]time.Duration{"asks": 100 * time.Millisecond, "leaves": time.Hour} {
		t.Run(name, func(t *testing.T) {
			long := newJob(t)
			q := &liveQueue{pending: []*ingestjob.Job{long}}
			started, release := make(chan struct{}), make(chan struct{})
			c := NewIngestWorkerController(q, blockedLong(long, started, release, nil),
				&IngestWorkerControllerConfig{Workers: 4, Interval: interval})
			done := runRound(context.Background(), c)
			within(t, started, "the long job starts")
			time.Sleep(350 * time.Millisecond)
			// 4 first claims, then 3 waiting workers, at most one each interval.
			if got := q.count(); got > 4+3*4 {
				t.Errorf("claims = %d while one job ran", got)
			}
			close(release)
			if r := within(t, done, "the round ends"); r.n != 1 || r.err != nil {
				t.Fatalf("round = %+v", r)
			}
		})
	}
}

func TestIngestWorker_ShutdownStopsAWaitingWorkerAtOnce(t *testing.T) {
	long := newJob(t)
	q := &liveQueue{pending: []*ingestjob.Job{long}}
	started := make(chan struct{})
	c := NewIngestWorkerController(q, blockedLong(long, started, nil, nil),
		&IngestWorkerControllerConfig{Workers: 4, Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := runRound(ctx, c)
	within(t, started, "the long job starts")
	time.Sleep(50 * time.Millisecond)
	cancel()
	if r := within(t, done, "the round ends on shutdown"); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("err = %v", r.err)
	}
}

func TestIngestWorker_APanicOrAnErrorDoesNotHangTheRound(t *testing.T) {
	t.Run("panic", func(t *testing.T) {
		q := &liveQueue{pending: []*ingestjob.Job{newJob(t)}}
		p := funcProcessor(func(context.Context, *ingestjob.Job) ([]byte, error) { panic("boom") })
		c := NewIngestWorkerController(q, p, &IngestWorkerControllerConfig{Workers: 4, Interval: time.Hour})
		if r := within(t, runRound(context.Background(), c), "the round ends after a panic"); r.n != 1 || r.err != nil {
			t.Fatalf("round = %+v", r)
		}
	})
	// The claim of one worker fails while another runs a job.
	for _, failOn := range []int{1, 2, 4} {
		long := newJob(t)
		q := &liveQueue{pending: []*ingestjob.Job{long}, failOn: failOn}
		started, release := make(chan struct{}), make(chan struct{})
		c := NewIngestWorkerController(q, blockedLong(long, started, release, nil),
			&IngestWorkerControllerConfig{Workers: 4, Interval: 10 * time.Millisecond})
		done := runRound(context.Background(), c)
		if failOn > 1 {
			within(t, started, "the long job starts")
		}
		if failOn == 1 {
			q.add(newJob(t))
		}
		close(release)
		if r := within(t, done, "the round ends after a claim error"); r.err == nil {
			t.Fatalf("failOn %d: the error is lost", failOn)
		}
	}
}
