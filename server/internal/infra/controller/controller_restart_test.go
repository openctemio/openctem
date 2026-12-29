package controller

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/controllerlease"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What happens to the job of a server that is killed, stopped or cut off from
// the database. The tests run on the fake clock of testing/synctest, with the
// real durations and without waiting.

// clockLeases is a lease store that keeps the times of its leases, like the
// table does.
type clockLeases struct {
	mu    sync.Mutex
	rows  map[string]*clockLease
	taken []time.Duration // the ttl of each take
}

type clockLease struct {
	controllerlease.Lease
	until time.Time
}

func newClockLeases() *clockLeases { return &clockLeases{rows: map[string]*clockLease{}} }

func (s *clockLeases) TryAcquire(ctx context.Context, name, holder string, ttl time.Duration) (controllerlease.Lease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return controllerlease.Lease{}, false, ctx.Err()
	}
	row := s.rows[name]
	if row == nil {
		row = &clockLease{}
		s.rows[name] = row
	}
	if time.Now().Before(row.until) {
		return controllerlease.Lease{}, false, nil
	}
	row.Lease = controllerlease.Lease{Name: name, Holder: holder, Epoch: row.Epoch + 1}
	row.until = time.Now().Add(ttl)
	s.taken = append(s.taken, ttl)
	return row.Lease, true, nil
}

func (s *clockLeases) Renew(_ context.Context, l controllerlease.Lease, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.rows[l.Name]
	if row.Lease != l || !time.Now().Before(row.until) {
		return false, nil
	}
	row.until = time.Now().Add(ttl)
	return true, nil
}

func (s *clockLeases) Release(_ context.Context, l controllerlease.Lease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if row := s.rows[l.Name]; row.Lease == l {
		row.until = time.Time{}
	}
	return nil
}

func (s *clockLeases) Holder(_ context.Context, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rows[name].Holder, nil
}

func (s *clockLeases) held(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.rows["controller:"+name]
	return row != nil && time.Now().Before(row.until)
}

// cutOff is the connection of one server to the store. While down is set,
// renewals and releases do not arrive: they fail, or hang as long as hang.
type cutOff struct {
	*clockLeases
	mu   sync.Mutex
	down bool
	hang time.Duration
}

func (c *cutOff) set(down bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = down
}

func (c *cutOff) lost() error {
	c.mu.Lock()
	down, hang := c.down, c.hang
	c.mu.Unlock()
	if !down {
		return nil
	}
	time.Sleep(hang)
	return errors.New("database unavailable")
}

func (c *cutOff) Renew(ctx context.Context, l controllerlease.Lease, ttl time.Duration) (bool, error) {
	if err := c.lost(); err != nil {
		return false, err
	}
	return c.clockLeases.Renew(ctx, l, ttl)
}

func (c *cutOff) Release(ctx context.Context, l controllerlease.Lease) error {
	if err := c.lost(); err != nil {
		return err
	}
	return c.clockLeases.Release(ctx, l)
}

// job is a daily controller whose run takes work; it records its runs over
// all servers that share it.
type job struct {
	work      time.Duration
	exclusive bool

	mu                sync.Mutex
	runs, now, most   int
	complete, stopped int
}

func (j *job) Name() string            { return "daily" }
func (j *job) Interval() time.Duration { return 24 * time.Hour }
func (j *job) Exclusive() bool         { return j.exclusive }
func (j *job) Reconcile(ctx context.Context) (int, error) {
	j.mu.Lock()
	j.runs++
	j.now++
	j.most = max(j.most, j.now)
	j.mu.Unlock()
	var err error
	select {
	case <-time.After(j.work):
	case <-ctx.Done():
		err = ctx.Err()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.now--
	if err != nil {
		j.stopped++
	} else {
		j.complete++
	}
	return 0, err
}

func (j *job) state() (runs, complete, stopped, most int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.runs, j.complete, j.stopped, j.most
}

func startServer(t *testing.T, store controllerlease.Store, holder string, log *logger.Logger, c Controller) (*Manager, context.CancelFunc) {
	t.Helper()
	m := NewManager(&ManagerConfig{Logger: log, Leases: store, LeaseHolder: holder})
	m.Register(c)
	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return m, cancel
}

func pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// A server is killed during a daily job. The next server, started at once,
// runs the job within minutes, and says once that it waits and for whom.
func TestManager_JobOfAKilledServerRunsWithTheNextStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newClockLeases()
		dying := &cutOff{clockLeases: store}
		_, kill := startServer(t, dying, "server-a", logger.NewNop(), &job{work: 20 * time.Hour, exclusive: true})
		pass(7 * time.Minute)
		dying.set(true) // nothing it still does reaches the store
		kill()
		synctest.Wait()

		var out bytes.Buffer
		log := logger.New(logger.Config{Level: "info", Format: "text", Output: &out})
		next := &job{work: time.Minute, exclusive: true}
		m, end := startServer(t, store, "server-b", log, next)
		defer end()
		pass(6*time.Minute + time.Second)
		if runs, _, _, _ := next.state(); runs != 1 {
			t.Errorf("the job ran %d times in the 6 minutes after the new start, want 1", runs)
		}
		pass(23 * time.Hour)
		if runs, _, _, _ := next.state(); runs != 1 {
			t.Errorf("the job ran %d times before its next interval, want 1", runs)
		}
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
		lines := 0
		for l := range strings.Lines(out.String()) {
			if strings.Contains(l, "waits for its lease") {
				lines++
				if !strings.Contains(l, "INFO") || !strings.Contains(l, "server-a") || !strings.Contains(l, "daily") {
					t.Errorf("line does not name the job and the holder: %s", l)
				}
			}
		}
		if lines != 1 {
			t.Errorf("%d lines say that the job waits, want 1:\n%s", lines, out.String())
		}
	})
}

// A lease left by v0.37.0 that ends in 5 to 10 minutes is too short to be taken
// over at once: the start-up run waits until it has ended.
func TestManager_StartWaitsForAShortLeftoverLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newClockLeases()
		_, _, _ = store.TryAcquire(context.Background(), "controller:daily", "server-a", 8*time.Minute)
		j := &job{exclusive: true}
		m, end := startServer(t, store, "server-b", logger.NewNop(), j)
		defer end()
		pass(8*time.Minute - time.Second)
		if runs, _, _, _ := j.state(); runs != 0 {
			t.Errorf("ran %d times while the lease was held", runs)
		}
		pass(time.Minute + 2*time.Second)
		if runs, _, _, _ := j.state(); runs != 1 {
			t.Errorf("ran %d times after the lease had ended, want 1", runs)
		}
		_ = m.Stop()
	})
}

// A run longer than the lease keeps it by renewing it, and the server that
// waits gives up after a while.
func TestManager_LongRunKeepsItsLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newClockLeases()
		j := &job{work: 3 * time.Hour, exclusive: true}
		a, endA := startServer(t, store, "server-a", logger.NewNop(), j)
		defer endA()
		synctest.Wait()
		b, endB := startServer(t, store, "server-b", logger.NewNop(), j)
		defer endB()
		pass(4 * time.Hour)
		if runs, complete, _, _ := j.state(); runs != 1 || complete != 1 {
			t.Errorf("runs=%d complete=%d, want one run, completed", runs, complete)
		}
		if ttl := store.taken[0]; ttl > 5*time.Minute {
			t.Errorf("the lease was taken for %v, want 5 minutes at most", ttl)
		}
		_, _ = a.Stop(), b.Stop()
	})
}

// A holder that cannot renew stops its run by the time its lease ends, also
// when the renewal hangs, and never runs beside the next holder.
func TestManager_RunStopsWhenItsLeaseEndsUnrenewed(t *testing.T) {
	for name, hang := range map[string]time.Duration{"renewal fails": 0, "renewal hangs": 30 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newClockLeases()
				j := &job{work: 3 * time.Hour, exclusive: true}
				cut := &cutOff{clockLeases: store, hang: hang}
				a, endA := startServer(t, cut, "server-a", logger.NewNop(), j)
				defer endA()
				pass(10 * time.Minute)
				cut.set(true)
				b, endB := startServer(t, store, "server-b", logger.NewNop(), j)
				defer endB()
				pass(6*time.Minute + time.Second)
				runs, _, stopped, most := j.state()
				if stopped != 1 {
					t.Error("the run went on after its lease had ended")
				}
				if runs != 2 || most != 1 {
					t.Errorf("runs=%d, at once=%d; want the second server to run it, alone", runs, most)
				}
				_, _ = b.Stop(), a.Stop()
			})
		})
	}
}

// A short outage does not end a run: the renewal is tried again before the
// lease ends.
func TestManager_RunSurvivesAShortOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		j := &job{work: time.Hour, exclusive: true}
		cut := &cutOff{clockLeases: newClockLeases()}
		m, end := startServer(t, cut, "server-a", logger.NewNop(), j)
		defer end()
		pass(10*time.Minute - time.Second)
		cut.set(true)
		pass(3 * time.Minute)
		cut.set(false)
		pass(time.Hour)
		if _, complete, stopped, _ := j.state(); complete != 1 || stopped != 0 {
			t.Errorf("complete=%d stopped=%d, want the run to complete", complete, stopped)
		}
		_ = m.Stop()
	})
}

// Three servers start together: never two run the job at once, each does its
// run at the start, and at the next ticks the job runs once, not once per
// server.
func TestManager_ThreeServersStartingTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newClockLeases()
		j := &job{work: 90 * time.Second, exclusive: true}
		var ms []*Manager
		for _, holder := range []string{"server-a", "server-b", "server-c"} {
			m, end := startServer(t, store, holder, logger.NewNop(), j)
			defer end()
			ms = append(ms, m)
		}
		pass(time.Hour)
		first, _, _, most := j.state()
		if first != 3 || most != 1 {
			t.Errorf("runs at the start=%d, at once=%d; want 3, one after another", first, most)
		}
		for day := 1; day <= 3; day++ {
			pass(24 * time.Hour)
			if runs, _, _, _ := j.state(); runs != first+day {
				t.Errorf("day %d: %d runs after the start, want %d", day, runs-first, day)
			}
		}
		for _, m := range ms {
			_ = m.Stop()
		}
	})
}

// Stop and the end of the context end the wait for a lease at once.
func TestManager_StopEndsTheWaitForALease(t *testing.T) {
	for _, how := range []string{"stop", "context"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newClockLeases()
				_, _, _ = store.TryAcquire(context.Background(), "controller:daily", "server-a", 24*time.Hour)
				j := &job{exclusive: true}
				m, end := startServer(t, store, "server-b", logger.NewNop(), j)
				defer end()
				pass(90 * time.Second)
				began := time.Now()
				if how == "context" {
					end()
					m.wg.Wait()
				}
				_ = m.Stop()
				if took := time.Since(began); took != 0 {
					t.Errorf("the wait ended after %v", took)
				}
				if runs, _, _, _ := j.state(); runs != 0 {
					t.Errorf("ran %d times without the lease", runs)
				}
			})
		})
	}
}

// A stop lets a run in progress end and releases its lease, so the next
// server gets the job at its start.
func TestManager_StopLetsARunEndAndReleasesTheLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newClockLeases()
		j := &job{work: 4 * time.Second, exclusive: true}
		m, end := startServer(t, store, "server-a", logger.NewNop(), j)
		defer end()
		pass(time.Second)
		_ = m.Stop()
		if _, complete, stopped, _ := j.state(); complete != 1 || stopped != 0 {
			t.Errorf("complete=%d stopped=%d, want the run to complete", complete, stopped)
		}
		if store.held("daily") {
			t.Error("the lease is still held after the stop")
		}
	})
}
