package integration

// Two changes of one scope entry or exclusion at the same time. Rules:
// docs/specs/scope-concurrent-change.md.

import (
	"context"
	"errors"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// meanwhile runs what another person does after the row was read, once.
type meanwhile struct{ do func() }

func (m *meanwhile) run() {
	if do := m.do; do != nil {
		m.do = nil
		do()
	}
}

type readThenTarget struct {
	scopedom.TargetRepository
	*meanwhile
}

func (r readThenTarget) GetByID(ctx context.Context, tenantID, id shared.ID) (*scopedom.Target, error) {
	t, err := r.TargetRepository.GetByID(ctx, tenantID, id)
	r.run()
	return t, err
}

type readThenExclusion struct {
	scopedom.ExclusionRepository
	*meanwhile
}

func (r readThenExclusion) GetByID(ctx context.Context, tenantID, id shared.ID) (*scopedom.Exclusion, error) {
	e, err := r.ExclusionRepository.GetByID(ctx, tenantID, id)
	r.run()
	return e, err
}

func TestScopeChange_AtTheSameTime_DB(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db).String()
	pdb := &postgres.DB{DB: db}
	targets, exclusions := postgres.NewScopeTargetRepository(pdb), postgres.NewScopeExclusionRepository(pdb)
	service := func(tr scopedom.TargetRepository, er scopedom.ExclusionRepository) *scopeapp.Service {
		s := scopeapp.NewService(tr, er, postgres.NewAssetRepository(pdb), logger.NewNop())
		s.SetCoverage(nil, unrestrictedScope{})
		return s
	}
	between := &meanwhile{}
	one := service(readThenTarget{targets, between}, readThenExclusion{exclusions, between})
	other := service(targets, exclusions)

	add := func(query string) string {
		t.Helper()
		var id string
		if err := db.QueryRowContext(ctx, query, tenant).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	pendingExclusion := func(pattern string) string {
		return add(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status)
			VALUES ($1, 'domain', '` + pattern + `', 'test', 'pending') RETURNING id`)
	}
	status := func(table, id string) string {
		t.Helper()
		var s string
		if err := db.QueryRowContext(ctx, `SELECT status FROM `+table+` WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	must := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// refused wants the change answered as one of an entry that changed.
	refused := func(t *testing.T, err error) {
		t.Helper()
		var de *shared.DomainError
		if !errors.As(err, &de) || de.Code != "SCOPE_ENTRY_CHANGED" || !errors.Is(err, shared.ErrConflict) {
			t.Errorf("answer = %v; want SCOPE_ENTRY_CHANGED", err)
		}
	}
	text := "corrected"

	t.Run("an entry is corrected while rejected", func(t *testing.T) {
		id := add(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, approvals_required)
			VALUES ($1, 'domain', 'one.example.com', 'pending', 'manual', 1) RETURNING id`)
		between.do = func() {
			must(other.RejectTarget(ctx, id, tenant, scopeapp.Actor{UserID: shared.NewID().String(), CanApprove: true}))
		}
		_, err := one.UpdateTarget(ctx, id, tenant, scopeapp.UpdateTargetInput{Description: &text})
		refused(t, err)
		if got := status("scope_targets", id); got != "rejected" {
			t.Errorf("the entry is %s, want rejected", got)
		}
	})

	t.Run("an exclusion is edited while lifted", func(t *testing.T) {
		id := pendingExclusion("two.example.com")
		must(other.ApproveExclusion(ctx, id, tenant, shared.NewID().String()))
		between.do = func() {
			must(other.DeactivateExclusion(ctx, id, tenant, scopedom.Reviewer{UserID: shared.NewID().String(), CanApprove: true}))
		}
		_, err := one.UpdateExclusion(ctx, id, tenant, scopeapp.UpdateExclusionInput{Reason: &text})
		refused(t, err)
		if got := status("scope_exclusions", id); got != "inactive" {
			t.Errorf("the exclusion is %s, want inactive", got)
		}
		must(one.UpdateExclusion(ctx, id, tenant, scopeapp.UpdateExclusionInput{Reason: &text}))
	})

	t.Run("an exclusion is removed while approved", func(t *testing.T) {
		id := pendingExclusion("three.example.com")
		between.do = func() { must(other.ApproveExclusion(ctx, id, tenant, shared.NewID().String())) }
		who := scopedom.Reviewer{UserID: shared.NewID().String(), CanApprove: true}
		refused(t, one.DeleteExclusion(ctx, id, tenant, who))
		if got := status("scope_exclusions", id); got != "active" {
			t.Fatalf("the exclusion is %s, want active", got)
		}
		must(nil, one.DeleteExclusion(ctx, id, tenant, who))
	})

	t.Run("an exclusion is approved while removed", func(t *testing.T) {
		id := pendingExclusion("four.example.com")
		between.do = func() { must(nil, other.DeleteExclusion(ctx, id, tenant, scopedom.Reviewer{})) }
		if _, err := one.ApproveExclusion(ctx, id, tenant, shared.NewID().String()); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("answer = %v; want not found", err)
		}
	})

	t.Run("one read saved twice", func(t *testing.T) {
		tid, _ := shared.IDFromString(tenant)
		e, err := scopedom.NewExclusion(tid, scopedom.ExclusionTypeDomain, "five.example.com", "test", nil, "")
		must(nil, err)
		must(nil, exclusions.Create(ctx, e))
		must(nil, e.TakeEffect(""))
		must(nil, exclusions.Update(ctx, e))
		must(nil, e.Deactivate())
		must(nil, exclusions.Update(ctx, e))
	})

	t.Run("one entry saved twice", func(t *testing.T) {
		tid, _ := shared.IDFromString(tenant)
		e, err := scopedom.NewTarget(tid, scopedom.TargetTypeDomain, "six.example.com", "", "")
		must(nil, err)
		must(nil, targets.Create(ctx, e))
		e.UpdateDescription("first")
		must(nil, targets.Update(ctx, e))
		e.UpdateDescription("second")
		must(nil, targets.Update(ctx, e))
	})
}
