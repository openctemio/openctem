package scope

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// panicOnceRepo panics in the first pass and behaves normally after.
type panicOnceRepo struct {
	*fakeEffectsRepo
	panicked atomic.Bool
}

func (p *panicOnceRepo) CloseOutOfScope(ctx context.Context, tid shared.ID, limit int) ([]shared.ID, error) {
	if p.panicked.CompareAndSwap(false, true) {
		panic("pass failed")
	}
	return p.fakeEffectsRepo.CloseOutOfScope(ctx, tid, limit)
}

// A kicked pass that panics is recovered, and the tenant is not left marked
// in flight: the next Kick runs a pass.
func TestEffectsKick_PanicFreesTheTenant(t *testing.T) {
	tid := shared.NewID()
	repo := &panicOnceRepo{fakeEffectsRepo: newFakeEffectsRepo(tid)}
	e := NewEffects(repo, nil, logger.NewNop())

	waitIdle := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			e.mu.Lock()
			busy := e.inFlight[tid]
			e.mu.Unlock()
			if !busy {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("tenant still marked in flight")
	}

	e.Kick(tid)
	waitIdle()
	if !repo.panicked.Load() {
		t.Fatal("the first pass did not run")
	}
	e.Kick(tid)
	waitIdle()
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if repo.closes[tid] != 1 {
		t.Fatalf("passes after the panic = %d, want 1", repo.closes[tid])
	}
}
