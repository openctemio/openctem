package routes

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// dyingValidator stands for a process that stops between the status write and
// the check: it never returns normally.
type dyingValidator struct{}

func (dyingValidator) ValidateFinding(context.Context, shared.ID, shared.ID) (shared.ID, error) {
	panic("process died")
}

// The note that a check is owed is written with the fix report itself, so a
// process that dies before queuing the check cannot lose it.
func TestFindingRecheck_MarkerWrittenWithTheFixReport_DB(t *testing.T) {
	h, _ := newEffectsHarness(t)
	db := &postgres.DB{DB: h.db}
	actions := finding.NewFindingActionsService(postgres.NewFindingRepository(db), postgres.NewAccessControlRepository(db),
		postgres.NewGroupRepository(db), postgres.NewAssetRepository(db), nil, h.db, logger.NewNop())
	actions.SetStatusEffects(h.vuln)
	actions.SetAutoValidator(dyingValidator{})
	fa := h.findingA
	h.exec(`UPDATE findings SET status = 'in_progress', assigned_to = $2 WHERE id = $1`, fa.String(), h.memberA.String())

	func() {
		defer func() { _ = recover() }()
		_, _ = actions.BulkFixApplied(context.Background(), h.tenant.String(), h.memberA.String(), finding.BulkFixAppliedInput{
			Filter: vulnerability.NewFindingFilter().WithTenantID(h.tenant).WithAssetID(h.assetA), Note: "patched",
		})
	}()
	if h.statusOf(fa) != "fix_applied" {
		t.Fatalf("status = %s", h.statusOf(fa))
	}
	if n := h.count(`SELECT COUNT(*) FROM durable_jobs WHERE tenant_id = $1 AND subject_id = $2 AND kind = 'finding_recheck'`,
		h.tenant.String(), fa.String()); n != 1 {
		t.Fatalf("owed-check rows = %d, want 1", n)
	}
}
