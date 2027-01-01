package controller

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// keptSummaries stands for the cache: it keeps every answer by its key and
// counts the reads that reached the database.
type keptSummaries struct {
	mu    sync.Mutex
	kept  map[string]module.OpenSummary
	reads atomic.Int32
	slow  time.Duration
}

func (k *keptSummaries) GetOrSetFallback(ctx context.Context, key string,
	load func(context.Context) (*module.OpenSummary, error)) (*module.OpenSummary, error) {
	k.mu.Lock()
	v, ok := k.kept[key]
	k.mu.Unlock()
	if ok {
		return &v, nil
	}
	k.reads.Add(1)
	time.Sleep(k.slow)
	s, err := load(ctx)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.kept[key] = *s
	return s, nil
}

// The home page's open findings read is shared and kept per organization and
// reader's scope: a reader never gets the figure counted for another scope.
func TestOpenSummary_KeptPerReaderScope(t *testing.T) {
	f := newInformationalFixture(t)
	ctx := context.Background()
	repo := postgres.NewDashboardRepository(f.db)
	kept := &keptSummaries{kept: map[string]module.OpenSummary{}}
	repo.KeepOpenSummaries(kept)

	member := &shared.DataScope{TenantID: f.tenant, UserID: f.member}
	nobody := &shared.DataScope{TenantID: f.tenant, UserID: shared.NewID()}
	type figures struct {
		work, informational, held int
		neverFound                bool
	}
	readers := []struct {
		name   string
		tenant shared.ID
		scope  *shared.DataScope
		want   figures
	}{
		{"the organization", f.tenant, nil, figures{work: 3, informational: 3, held: 2}},
		{"a member of one asset", f.tenant, member, figures{work: 2, informational: 1, held: 2}},
		{"a member of no asset", f.tenant, nobody, figures{neverFound: true}},
		{"another organization", f.other, nil, figures{work: 1, informational: 1}},
	}
	// Twice over: the second round is answered from what was kept.
	for round := 1; round <= 2; round++ {
		for _, r := range readers {
			s, err := repo.GetOpenSummary(ctx, r.tenant, r.scope)
			if err != nil {
				t.Fatalf("%s: %v", r.name, err)
			}
			got := figures{s.Open.Work, s.Open.Informational, s.Open.Held, s.NeverFound}
			if got != r.want {
				t.Errorf("round %d, %s: %+v, want %+v", round, r.name, got, r.want)
			}
		}
	}
	if n := kept.reads.Load(); n != int32(len(readers)) {
		t.Errorf("%d reads of the database, want one for each of %d readers", n, len(readers))
	}

	// A reader who may not see a campaign has a scope of their own, whatever
	// their assets: the membership rule names them.
	before := kept.reads.Load()
	for range 2 {
		viewer := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: f.member})
		if _, err := repo.GetOpenSummary(viewer, f.tenant, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := kept.reads.Load() - before; n != 1 {
		t.Errorf("a viewer under the campaign rule: %d reads, want its own one", n)
	}
}

// Ten people opening the home page at once run one read.
func TestOpenSummary_TenAtOnceReadOnce(t *testing.T) {
	f := newInformationalFixture(t)
	repo := postgres.NewDashboardRepository(f.db)
	kept := &keptSummaries{kept: map[string]module.OpenSummary{}, slow: 300 * time.Millisecond}
	repo.KeepOpenSummaries(kept)

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := repo.GetOpenSummary(context.Background(), f.tenant, nil)
			if err != nil || s.Open.Work != 3 {
				t.Errorf("read: %+v, %v", s, err)
			}
		}()
	}
	wg.Wait()
	if n := kept.reads.Load(); n != 1 {
		t.Errorf("%d reads of the database, want 1", n)
	}
}
