package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeReads struct {
	mu       sync.Mutex
	due      []jira.ChangeRead
	claims   int
	finished map[shared.ID]jira.ReadResult
}

func (f *fakeReads) ClaimDue(_ context.Context, limit int, lease time.Duration) ([]jira.ChangeRead, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if lease <= jiraReadTimeout {
		return nil, errors.New("the lease ends before the round may")
	}
	f.claims++
	n := min(limit, len(f.due))
	out := f.due[:n]
	f.due = f.due[n:]
	return out, nil
}

func (f *fakeReads) FinishRead(_ context.Context, r jira.ChangeRead, res jira.ReadResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished[r.IntegrationID] = res
	return nil
}

func (f *fakeReads) Purge(context.Context) (int64, error) { return 0, nil }

func (f *fakeReads) done(ids ...shared.ID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if _, ok := f.finished[id]; !ok {
			return false
		}
	}
	return true
}

// slowSite never answers one connection until hold is closed.
type slowSite struct {
	slow shared.ID
	hold chan struct{}
}

func (s *slowSite) ReadChanges(_ context.Context, r jira.ChangeRead) jira.ReadResult {
	if r.IntegrationID == s.slow {
		<-s.hold
	}
	return jira.ReadResult{NextIn: time.Minute}
}

type refuseOrg struct{ tenant shared.ID }

func (g refuseOrg) CheckAccess(_ context.Context, id shared.ID) error {
	if id == g.tenant {
		return errors.New("suspended")
	}
	return nil
}

func jiraRead() jira.ChangeRead {
	return jira.ChangeRead{TenantID: shared.NewID(), IntegrationID: shared.NewID()}
}

// One site that does not answer keeps one worker, not the tick nor the
// other connections.
func TestJiraChangeReads_ASlowSiteDelaysNobody(t *testing.T) {
	slow, a, b := jiraRead(), jiraRead(), jiraRead()
	store := &fakeReads{due: []jira.ChangeRead{slow, a}, finished: map[shared.ID]jira.ReadResult{}}
	site := &slowSite{slow: slow.IntegrationID, hold: make(chan struct{})}
	c := NewJiraChangeReadController(store, site, nil, logger.NewNop())
	ticked := make(chan struct{})
	go func() { _, _ = c.Reconcile(context.Background()); close(ticked) }()
	select {
	case <-ticked:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick waits for a slow site")
	}
	store.mu.Lock()
	store.due = append(store.due, b)
	store.mu.Unlock()
	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); !store.done(a.IntegrationID, b.IntegrationID); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the other connections were not read")
		}
	}
	close(site.hold)
	c.Wait()
	if !store.done(slow.IntegrationID) {
		t.Fatal("the slow round was not stored")
	}
}

// A round that panics frees its worker; the connection is read again when its
// lease ends.
func TestJiraChangeReads_APanicFreesTheWorker(t *testing.T) {
	store := &fakeReads{finished: map[shared.ID]jira.ReadResult{}}
	c := NewJiraChangeReadController(store, panicSite{}, nil, logger.NewNop())
	for range 3 {
		for range jiraReadWorkers {
			store.due = append(store.due, jiraRead())
		}
		if n, err := c.Reconcile(context.Background()); err != nil || n != jiraReadWorkers {
			t.Fatalf("started %d rounds (%v), want %d", n, err, jiraReadWorkers)
		}
		c.Wait()
	}
}

type panicSite struct{}

func (panicSite) ReadChanges(context.Context, jira.ChangeRead) jira.ReadResult { panic("x") }

// No more rounds than workers, and a suspended organization is not read.
func TestJiraChangeReads_BoundedAndGated(t *testing.T) {
	store := &fakeReads{finished: map[shared.ID]jira.ReadResult{}}
	site := &slowSite{slow: shared.NewID(), hold: make(chan struct{})}
	for i := 0; i < jiraReadWorkers+3; i++ {
		store.due = append(store.due, jira.ChangeRead{TenantID: shared.NewID(), IntegrationID: site.slow})
	}
	c := NewJiraChangeReadController(store, site, nil, logger.NewNop())
	for i := 0; i < 3; i++ {
		if _, err := c.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(store.due) != 3 || store.claims != 1 {
		t.Fatalf("claimed beyond the workers: %d left, %d claims", len(store.due), store.claims)
	}
	close(site.hold)
	c.Wait()

	gone := jiraRead()
	store = &fakeReads{due: []jira.ChangeRead{gone}, finished: map[shared.ID]jira.ReadResult{}}
	c = NewJiraChangeReadController(store, site, refuseOrg{gone.TenantID}, logger.NewNop())
	if _, err := c.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Wait()
	if len(store.finished) != 0 {
		t.Fatal("a suspended organization's connection was read")
	}
}
