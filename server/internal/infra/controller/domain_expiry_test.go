package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/domainexpiry"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeExpiryChecker struct {
	asked   []shared.ID
	failFor shared.ID
}

func (f *fakeExpiryChecker) CheckTenant(_ context.Context, id shared.ID) (domainexpiry.Result, error) {
	f.asked = append(f.asked, id)
	if id == f.failFor {
		return domainexpiry.Result{}, errors.New("database busy")
	}
	return domainexpiry.Result{}, nil
}

// Organizations without the attack-surface module are skipped, and one
// failure does not stop the others.
func TestDomainExpiryController_Reconcile(t *testing.T) {
	ids := mkTenantIDs(3)
	f := &fakeExpiryChecker{failFor: ids[0]}
	guard := &fakeModuleGuard{disabledByTenant: map[string]map[string]bool{ids[1].String(): {moduledom.ModuleAttackSurface: true}}}
	c := NewDomainExpiryController(f, &tenantListerMock{ids: ids}, guard, logger.NewNop())
	if n, err := c.Reconcile(context.Background()); err != nil || n != 1 {
		t.Fatalf("reconcile = %d %v", n, err)
	}
	if !slices.Equal(f.asked, []shared.ID{ids[0], ids[2]}) {
		t.Fatalf("asked = %v", f.asked)
	}
	if _, err := NewDomainExpiryController(f, &tenantListerMock{err: errors.New("db")}, nil, logger.NewNop()).Reconcile(context.Background()); err == nil {
		t.Fatal("a failed tenant list must be returned")
	}
}
