package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fakeAssetQueue is a queue of rows where any batch that holds a slow row
// stops at its bound, as the database does, and is rolled back.
type fakeAssetQueue struct {
	rows     []int
	slow     map[int]bool
	deferred []int
	sizes    []int
	bounds   []time.Duration
}

func (f *fakeAssetQueue) batch(_ context.Context, limit int, bound time.Duration) (int, int, error) {
	f.sizes = append(f.sizes, limit)
	f.bounds = append(f.bounds, bound)
	n := min(limit, len(f.rows))
	for _, r := range f.rows[:n] {
		if f.slow[r] {
			return 0, 0, fmt.Errorf("process: %w", shared.ErrQueryTimeout)
		}
	}
	f.rows = f.rows[n:]
	return n, n, nil
}

func (f *fakeAssetQueue) deferHead(_ context.Context, _ time.Duration) (string, string, bool, error) {
	if len(f.rows) == 0 {
		return "", "", false, nil
	}
	f.deferred = append(f.deferred, f.rows[0])
	f.rows = f.rows[1:]
	return "t", "a", true, nil
}

func newFakeAssetQueue(n int, slow ...int) *fakeAssetQueue {
	f := &fakeAssetQueue{slow: map[int]bool{}}
	for i := 0; i < n; i++ {
		f.rows = append(f.rows, i)
	}
	for _, s := range slow {
		f.slow[s] = true
	}
	return f
}

// A batch that stops is never claimed again unchanged: the size drops to a
// quarter until one row, that row is deferred, and the rest drains in the
// same tick; the size then grows back. Every batch is bounded below the
// deadline.
func TestBoundedQueue_DefersTheRowThatStopsEveryBatch(t *testing.T) {
	f := newFakeAssetQueue(1200, 700)
	q := newBoundedQueue("test", 500, nil)
	clock := time.Unix(0, 0)
	q.now = func() time.Time { clock = clock.Add(50 * time.Millisecond); return clock }
	deadline := clock.Add(time.Minute)

	n, err := q.drain(context.Background(), deadline, f.batch, f.deferHead)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1199 || len(f.rows) != 0 || len(f.deferred) != 1 || f.deferred[0] != 700 {
		t.Fatalf("refreshed %d, left %d, deferred %v", n, len(f.rows), f.deferred)
	}
	want := []int{500, 500, 125, 250, 62}
	for i, w := range want {
		if f.sizes[i] != w {
			t.Fatalf("batch sizes %v, want prefix %v", f.sizes, want)
		}
	}
	for _, b := range f.bounds {
		if b < queueMinBound || b > q.bound {
			t.Fatalf("batch bound %s outside [%s, %s]", b, queueMinBound, q.bound)
		}
	}
	if q.size <= 64 {
		t.Fatalf("batch size %d after draining, want it growing back toward %d", q.size, q.full)
	}
}

// No batch starts with less than the minimum bound left.
func TestBoundedQueue_NoBatchWithoutTime(t *testing.T) {
	f := newFakeAssetQueue(10)
	q := newBoundedQueue("test", 500, nil)
	now := time.Unix(0, 0)
	q.now = func() time.Time { return now }
	if n, err := q.drain(context.Background(), now.Add(queueMinBound/2), f.batch, f.deferHead); err != nil || n != 0 || len(f.sizes) != 0 {
		t.Fatalf("n=%d err=%v sizes=%v", n, err, f.sizes)
	}
}

// Any other error stops the tick and is returned.
func TestBoundedQueue_OtherErrorsAreReturned(t *testing.T) {
	q := newBoundedQueue("test", 500, nil)
	boom := errors.New("boom")
	_, err := q.drain(context.Background(), time.Now().Add(time.Minute),
		func(context.Context, int, time.Duration) (int, int, error) { return 0, 0, boom },
		func(context.Context, time.Duration) (string, string, bool, error) {
			t.Fatal("deferred on a non-timeout error")
			return "", "", false, nil
		})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
}
