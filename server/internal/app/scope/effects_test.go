package scope

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeEffectsRepo struct {
	mu      sync.Mutex
	tenants []shared.ID
	closes  map[shared.ID]int
	reopens map[shared.ID]int
	failFor shared.ID
	block   chan struct{}

	flagFailFor    shared.ID
	toFlag, toCopy int
	flagBatches    int
	marks          int
	finished       [][2]bool // done, failed
}

func (f *fakeEffectsRepo) TenantsWithScopeEffects(context.Context) ([]shared.ID, error) {
	return f.tenants, nil
}

func (f *fakeEffectsRepo) CloseOutOfScope(_ context.Context, tid shared.ID, limit int) ([]shared.ID, error) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if limit != EffectsBatch {
		return nil, errors.New("unexpected batch size")
	}
	if tid == f.failFor {
		return nil, errors.New("boom")
	}
	f.closes[tid]++
	return []shared.ID{shared.NewID()}, nil
}

func (f *fakeEffectsRepo) ReopenBackInScope(_ context.Context, tid shared.ID, _ int) ([]shared.ID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reopens[tid]++
	return nil, nil
}

func (f *fakeEffectsRepo) SyncAssetFlags(_ context.Context, tid shared.ID, limit int, _ bool) (scopedom.FlagMoves, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if tid == f.flagFailFor {
		return scopedom.FlagMoves{}, errors.New("flag boom")
	}
	n := min(f.toFlag, limit)
	f.toFlag -= n
	f.flagBatches++
	return scopedom.FlagMoves{Out: n}, nil
}

func (f *fakeEffectsRepo) SyncFlagCopies(_ context.Context, _ shared.ID, batch, maxBatches int) (int, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := min(f.toCopy, batch*maxBatches)
	f.toCopy -= n
	return n, f.toCopy > 0, nil
}

func (f *fakeEffectsRepo) MarkScopeChange(context.Context, shared.ID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marks++
	return nil
}

func (f *fakeEffectsRepo) ScopePassStart(context.Context) (time.Time, error) { return time.Now(), nil }

func (f *fakeEffectsRepo) FinishScopePass(_ context.Context, _ shared.ID, _ time.Time, done, failed bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished = append(f.finished, [2]bool{done, failed})
	return nil
}

func (f *fakeEffectsRepo) ScopeEffectState(context.Context, shared.ID) (scopedom.EffectState, error) {
	return scopedom.EffectState{}, nil
}

func newFakeEffectsRepo(tenants ...shared.ID) *fakeEffectsRepo {
	return &fakeEffectsRepo{tenants: tenants, closes: map[shared.ID]int{}, reopens: map[shared.ID]int{}}
}

// One organization failing does not stop the pass over the others, and
// every organization gets a close then a reopen.
func TestEffectsReconcileAll(t *testing.T) {
	a, b, c := shared.NewID(), shared.NewID(), shared.NewID()
	repo := newFakeEffectsRepo(a, b, c)
	repo.failFor = b
	e := NewEffects(repo, nil, logger.NewNop())
	n, err := e.ReconcileAll(context.Background())
	if err == nil {
		t.Fatal("a failed organization must fail the run, so operators see it")
	}
	if n != 2 {
		t.Fatalf("moved %d, want 2 (a and c)", n)
	}
	if repo.closes[a] != 1 || repo.closes[c] != 1 || repo.reopens[a] != 1 || repo.reopens[c] != 1 {
		t.Fatalf("closes %v reopens %v", repo.closes, repo.reopens)
	}
	if repo.reopens[b] != 0 {
		t.Fatal("a failed close must not go on to reopen")
	}
}

func TestEffectsReconcileTenantRejectsZero(t *testing.T) {
	e := NewEffects(newFakeEffectsRepo(), nil, logger.NewNop())
	if _, err := e.ReconcileTenant(context.Background(), shared.ID{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("err %v, want validation", err)
	}
}

// Kicks during a running pass fold into exactly one more pass; a nil
// reconciler ignores kicks.
func TestEffectsKickFolds(t *testing.T) {
	var nilEffects *Effects
	nilEffects.Kick(shared.NewID()) // must not panic

	tid := shared.NewID()
	repo := newFakeEffectsRepo()
	repo.block = make(chan struct{})
	e := NewEffects(repo, nil, logger.NewNop())
	e.Kick(tid)
	e.Kick(tid)
	e.Kick(tid)
	close(repo.block)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.mu.Lock()
		busy := e.inFlight[tid]
		e.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if repo.closes[tid] != 2 {
		t.Fatalf("passes %d, want 2 (the first and one folded)", repo.closes[tid])
	}
}

// One pass flags in batches until nothing is left, and stops at its share.
func TestEffectsFlagsRunInBatches(t *testing.T) {
	tid := shared.NewID()
	repo := newFakeEffectsRepo(tid)
	repo.toFlag, repo.toCopy = 2*FlagAssetBatch+1, 3*FlagCopyBatch+1
	e := NewEffects(repo, nil, logger.NewNop())
	res, err := e.ReconcileTenant(context.Background(), tid)
	if err != nil {
		t.Fatal(err)
	}
	if res.Assets.Out != 2*FlagAssetBatch+1 || res.Copies != 3*FlagCopyBatch+1 || repo.flagBatches != 3 {
		t.Fatalf("assets %+v copies %d, batches %d", res.Assets, res.Copies, repo.flagBatches)
	}

	repo.toFlag, repo.flagBatches = (flagPassBatches+5)*FlagAssetBatch, 0
	if _, err = e.ReconcileTenant(context.Background(), tid); err != nil {
		t.Fatal(err)
	}
	if last := repo.finished[len(repo.finished)-1]; last != [2]bool{false, false} {
		t.Fatalf("a pass that left work finished as %v (done, failed)", last)
	}
	if repo.flagBatches != flagPassBatches || repo.toFlag != 5*FlagAssetBatch {
		t.Fatalf("%d batches, %d left: want %d batches, the rest for the next pass", repo.flagBatches, repo.toFlag, flagPassBatches)
	}
}

// A failed flag pass is reported but does not stop the close and reopen.
func TestEffectsFlagFailureKeepsClosing(t *testing.T) {
	tid := shared.NewID()
	repo := newFakeEffectsRepo(tid)
	repo.flagFailFor = tid
	e := NewEffects(repo, nil, logger.NewNop())
	res, err := e.ReconcileTenant(context.Background(), tid)
	if err == nil {
		t.Fatal("the flag error is swallowed")
	}
	if len(res.Closed) != 1 || repo.reopens[tid] != 1 {
		t.Fatalf("closed %d, reopen passes %d: want 1 and 1", len(res.Closed), repo.reopens[tid])
	}
	if len(repo.finished) != 1 || !repo.finished[0][1] {
		t.Fatalf("pass recorded as %v, want failed", repo.finished)
	}
}

// A kicked change larger than one pass goes on at once until it is applied.
func TestEffectsKickFinishesLargeChange(t *testing.T) {
	tid := shared.NewID()
	repo := newFakeEffectsRepo(tid)
	repo.toFlag = (2*flagPassBatches + 1) * FlagAssetBatch
	e := NewEffects(repo, nil, logger.NewNop())
	e.Kick(tid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.mu.Lock()
		busy := e.inFlight[tid]
		e.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if repo.toFlag != 0 || repo.marks != 1 || !repo.finished[len(repo.finished)-1][0] {
		t.Fatalf("%d assets left, %d marks, passes %v", repo.toFlag, repo.marks, repo.finished)
	}
}
