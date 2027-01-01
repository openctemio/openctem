package scope

import (
	"context"
	"testing"
	"time"

	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// dueLetters serves due letters in pages, in their order.
type dueLetters struct {
	scopedom.LetterRepository
	due    []*scopedom.Letter
	marked []shared.ID
}

func (f *dueLetters) ListExpiryNoticeDue(_ context.Context, _, _ time.Time, after shared.ID, limit int) ([]*scopedom.Letter, error) {
	from := 0
	for i, l := range f.due {
		if l.ID == after {
			from = i + 1
		}
	}
	return f.due[from:min(from+limit, len(f.due))], nil
}

func (f *dueLetters) CountEntries(context.Context, shared.ID, shared.ID) (int, error) { return 1, nil }

func (f *dueLetters) MarkExpiryNoticed(_ context.Context, _, id shared.ID, _ int) (bool, error) {
	f.marked = append(f.marked, id)
	return true, nil
}

type scopeOff shared.ID

func (o scopeOff) TenantDisabledModules(_ context.Context, tenantID string) map[string]bool {
	return map[string]bool{moduledom.ModuleScopeConfig: tenantID == shared.ID(o).String()}
}

// An organization with the scope module off gets no letter notice and loses
// none (nothing is recorded), and its letters do not fill the batch.
func TestNotifyExpiring_SkipsTenantWithScopeOff(t *testing.T) {
	now := time.Now().UTC()
	off, on := shared.NewID(), shared.NewID()
	letter := func(tenant shared.ID) *scopedom.Letter {
		return &scopedom.Letter{ID: shared.NewID(), TenantID: tenant, Title: "Example", ValidUntil: now.Add(24 * time.Hour)}
	}
	repo := &dueLetters{due: []*scopedom.Letter{letter(off), letter(off), letter(on)}}
	var told []shared.ID
	ls := NewLetterService(repo, nil, func(_ context.Context, tenant shared.ID, _, _ string, _ *notificationdom.Message) {
		told = append(told, tenant)
	})
	ls.SetModuleGuard(scopeOff(off))

	sent, err := ls.NotifyExpiring(context.Background(), now, 2)
	if err != nil {
		t.Fatal(err)
	}
	if sent != 1 || len(told) != 1 || told[0] != on {
		t.Fatalf("sent=%d told=%v, want only the organization with the module on", sent, told)
	}
	if len(repo.marked) != 1 || repo.marked[0] != repo.due[2].ID {
		t.Fatalf("marked=%v, want only the announced letter", repo.marked)
	}
}
