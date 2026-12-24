package scope

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type activeByTenant struct {
	scopedom.ExclusionRepository
	mu   sync.Mutex
	list map[shared.ID][]*scopedom.Exclusion
}

func (r *activeByTenant) ListActive(_ context.Context, t shared.ID) ([]*scopedom.Exclusion, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list[t], nil
}

func (r *activeByTenant) add(t *testing.T, tenant shared.ID, name string) {
	t.Helper()
	e, err := scopedom.NewExclusion(tenant, scopedom.ExclusionTypeDomain, name, "test", nil, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Approve("approver"); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list[tenant] = append(r.list[tenant], e)
}

// heldReader answers one address per name; the read of a tenant in hold waits
// for its channel or the end of its context.
type heldReader struct {
	calls atomic.Int32
	hold  map[shared.ID]chan struct{}
	err   error // of the reads that end while it is set
}

func (h *heldReader) RecordedAddresses(ctx context.Context, t shared.ID, names, _ []string) ([]scopedom.RecordedAddress, error) {
	h.calls.Add(1)
	if ch := h.hold[t]; ch != nil {
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if h.err != nil {
		return nil, h.err
	}
	var out []scopedom.RecordedAddress
	for i, n := range names {
		out = append(out, scopedom.RecordedAddress{Name: n, Address: fmt.Sprintf("203.0.113.%d", i+1)})
	}
	return out, nil
}

func derivedService(repo *activeByTenant, r RecordedAddressReader) *Service {
	s := NewService(nil, repo, nil, logger.NewNop())
	s.SetRecordedAddresses(r)
	return s
}

func TestDerivedAddresses_OneReadForManyCallers(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, a, "vpn.example.com")
	repo.add(t, b, "vpn.example.org")
	r := &heldReader{hold: map[shared.ID]chan struct{}{a: make(chan struct{})}}
	s := derivedService(repo, r)

	const callers = 200
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Go(func() {
			d, err := s.DerivedAddresses(context.Background(), a.String())
			if err == nil && !d.Set().Contains(netip.MustParseAddr("203.0.113.1")) {
				err = errors.New("the address is missing")
			}
			errs <- err
		})
	}
	// Another tenant is served while the read of the first is held up.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.DerivedAddresses(ctx, b.String()); err != nil {
		t.Fatalf("the other tenant waited: %v", err)
	}
	// A caller that gives up does not end the read for the others.
	short, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if _, err := s.DerivedAddresses(short, a.String()); !errors.Is(err, ErrDerivedUnavailable) {
		t.Fatalf("a caller past its own deadline: %v", err)
	}
	close(r.hold[a])
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DerivedAddresses(context.Background(), a.String()); err != nil {
		t.Fatal(err)
	}
	if n := r.calls.Load(); n != 2 {
		t.Fatalf("%d reads, want one per tenant", n)
	}
}

// A new exclusion counts at once, whatever was read before it.
func TestDerivedAddresses_NewExclusionCountsAtOnce(t *testing.T) {
	a := shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, a, "vpn.example.com")
	r := &heldReader{}
	s := derivedService(repo, r)
	for want := 1; want <= 2; want++ {
		d, err := s.DerivedAddresses(context.Background(), a.String())
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := d.Set().Size(); n != uint64(want) || int(r.calls.Load()) != want {
			t.Fatalf("%d addresses after %d reads, want %d", n, r.calls.Load(), want)
		}
		repo.add(t, a, "mail.example.com")
	}
}

// Callers wait for a slow read for a limited time after its start; the read
// goes on, and what it found serves the work it held back.
func TestDerivedAddresses_SlowReadIsNotLost(t *testing.T) {
	a := shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, a, "vpn.example.com")
	r := &heldReader{hold: map[shared.ID]chan struct{}{a: make(chan struct{})}}
	s := derivedService(repo, r)
	s.derived.wait = 200 * time.Millisecond
	for i := range 3 {
		start := time.Now()
		if d, err := s.DerivedAddresses(context.Background(), a.String()); !errors.Is(err, ErrDerivedUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, %v", d, err)
		}
		// The wait counts from the start of the read, not again per caller.
		if waited := time.Since(start); i > 0 && waited > 150*time.Millisecond {
			t.Errorf("caller %d waited %s for a read that is late already", i, waited)
		}
	}
	close(r.hold[a])
	var d *DerivedAddresses
	for end := time.Now().Add(10 * time.Second); d == nil; time.Sleep(5 * time.Millisecond) {
		var err error
		if d, err = s.DerivedAddresses(context.Background(), a.String()); err != nil && time.Now().After(end) {
			t.Fatal(err)
		}
	}
	if d.Set().Empty() || r.calls.Load() != 1 {
		t.Fatalf("%d reads", r.calls.Load())
	}
	// Still there when a run held back by it is tried again.
	if left := time.Until(d.keepUntil); left < scanrundom.ScopeCheckRetry+time.Minute {
		t.Errorf("kept for %s, less than the wait of a run held back", left)
	}
	d.readAt = time.Now().Add(-time.Hour)
	if _, err := s.DerivedAddresses(context.Background(), a.String()); err != nil || r.calls.Load() != 1 {
		t.Errorf("the slow read is made again: %d reads (%v)", r.calls.Load(), err)
	}
	d.keepUntil = time.Now()
	if _, err := s.DerivedAddresses(context.Background(), a.String()); err != nil || r.calls.Load() != 2 {
		t.Errorf("the addresses are kept without end: %d reads (%v)", r.calls.Load(), err)
	}
}

// A read in the usual time is reused for derivedTTL and no longer.
func TestDerivedAddresses_UsualReadIsKeptShortly(t *testing.T) {
	a := shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, a, "vpn.example.com")
	r := &heldReader{}
	s := derivedService(repo, r)
	d, err := s.DerivedAddresses(context.Background(), a.String())
	if err != nil || !d.Fresh() {
		t.Fatal(err)
	}
	d.readAt = time.Now().Add(-derivedTTL)
	if _, err := s.DerivedAddresses(context.Background(), a.String()); err != nil || r.calls.Load() != 2 {
		t.Fatalf("%d reads (%v), want 2", r.calls.Load(), err)
	}
}

// A read ends at its own limit; the next caller reads again.
func TestDerivedAddresses_TimeLimit(t *testing.T) {
	a := shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, a, "vpn.example.com")
	r := &heldReader{hold: map[shared.ID]chan struct{}{a: make(chan struct{})}}
	s := derivedService(repo, r)
	s.derived.limit = 30 * time.Millisecond
	if d, err := s.DerivedAddresses(context.Background(), a.String()); !errors.Is(err, ErrDerivedUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, %v", d, err)
	}
	close(r.hold[a])
	if d, err := s.DerivedAddresses(context.Background(), a.String()); err != nil || d.Set().Empty() {
		t.Fatalf("after the limit: %v, %v", d, err)
	}
}

type panickingReader struct{ calls atomic.Int32 }

func (p *panickingReader) RecordedAddresses(context.Context, shared.ID, []string, []string) ([]scopedom.RecordedAddress, error) {
	if p.calls.Add(1) == 1 {
		panic("a bad stored value")
	}
	return []scopedom.RecordedAddress{{Name: "vpn.example.com", Address: "203.0.113.1"}}, nil
}

// A read that panics is a read that failed: the process goes on, and the next
// caller reads again.
func TestDerivedAddresses_ReadPanics(t *testing.T) {
	tenant := shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, tenant, "vpn.example.com")
	s := derivedService(repo, &panickingReader{})
	if _, err := s.DerivedAddresses(context.Background(), tenant.String()); !errors.Is(err, ErrDerivedUnavailable) {
		t.Fatalf("a read that panics: %v", err)
	}
	if d, err := s.DerivedAddresses(context.Background(), tenant.String()); err != nil || !d.Set().Contains(netip.MustParseAddr("203.0.113.1")) {
		t.Fatalf("the next read: %v", err)
	}
}

// A failed read is the answer of the callers that waited for it, and of no one
// after them: the next caller reads again at once.
func TestDerivedAddresses_FailedReadIsNotKept(t *testing.T) {
	tenant := shared.NewID()
	repo := &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{}}
	repo.add(t, tenant, "vpn.example.com")
	gate := make(chan struct{})
	r := &heldReader{hold: map[shared.ID]chan struct{}{tenant: gate}, err: errors.New("db down")}
	s := derivedService(repo, r)
	const callers = 12
	errs := make(chan error, callers)
	for range callers {
		go func() {
			_, err := s.DerivedAddresses(context.Background(), tenant.String())
			errs <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(gate)
	for range callers {
		if err := <-errs; !errors.Is(err, ErrDerivedUnavailable) {
			t.Fatalf("a caller of the failed read: %v", err)
		} else if !errors.Is(err, r.err) || err.Error() != ErrDerivedUnavailable.Error() {
			t.Fatalf("the cause is kept for errors.Is and is not in the text: %v", err)
		}
	}
	failed := r.calls.Load()
	r.err = nil
	if _, err := s.DerivedAddresses(context.Background(), tenant.String()); err != nil || r.calls.Load() != failed+1 {
		t.Fatalf("the next caller: %d reads after %d (%v)", r.calls.Load(), failed, err)
	}
}
