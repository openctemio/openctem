package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// scansByID serves scans by tenant and id, like the repository.
type scansByID struct {
	scan.Repository
	scans []*scan.Scan
}

func (r *scansByID) GetByTenantAndID(_ context.Context, tenant, id shared.ID) (*scan.Scan, error) {
	for _, s := range r.scans {
		if s.ID.Equals(id) && s.TenantID.Equals(tenant) {
			return s, nil
		}
	}
	return nil, shared.ErrNotFound
}

// A repeat of a start request (Idempotency-Key replay) is checked against the
// caller's data scope as of now: a scan whose targets and group members are
// all outside it is refused with the trigger's own answer, a scan with
// something left in scope is not, and another organization's scan is not found.
func TestCheckStartInDataScope(t *testing.T) {
	mine := &assetgroup.GroupAsset{ID: shared.NewID(), Name: "mine.example.com"}
	theirs := &assetgroup.GroupAsset{ID: shared.NewID(), Name: "theirs.example.com"}
	stub := &stubActScope{}
	sc := testScan("nuclei", "typed.example.com")
	sc.AssetGroupID = shared.NewID()
	svc := allowAllChecks(&Service{
		scanRepo:       &scansByID{scans: []*scan.Scan{sc}},
		assetGroupRepo: &stubGroupAssetsRepo{assets: []*assetgroup.GroupAsset{mine, theirs}},
		actScope:       stub,
		logger:         logger.NewNop(),
	})
	ctx := context.Background()
	tenant, id := sc.TenantID.String(), sc.ID.String()

	// Everything still in the caller's scope: the replay may go on.
	if err := svc.CheckStartInDataScope(ctx, tenant, id); err != nil {
		t.Fatalf("in scope: %v", err)
	}
	// Part of it left the scope: the run the caller started still has
	// targets they may act on; not a refusal.
	stub.assets = map[shared.ID]bool{theirs.ID: true}
	if err := svc.CheckStartInDataScope(ctx, tenant, id); err != nil {
		t.Fatalf("partly in scope: %v", err)
	}
	// All of it left the scope: refused like a trigger, as a validation
	// refusal that does not name a run.
	stub.assets[mine.ID] = true
	stub.targets = map[string]string{"typed.example.com": actscope.ReasonOutOfDataScope}
	err := svc.CheckStartInDataScope(ctx, tenant, id)
	var de *shared.DomainError
	if !errors.Is(err, shared.ErrValidation) || !errors.As(err, &de) || de.Code != "NO_TARGETS" {
		t.Fatalf("out of scope: %v, want the trigger's NO_TARGETS refusal", err)
	}
	// Another organization never sees the scan.
	if err := svc.CheckStartInDataScope(ctx, shared.NewID().String(), id); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("other organization: %v, want not found", err)
	}
	// A failed check refuses (fail closed).
	svc.actScope = &stubActScope{err: errors.New("db down")}
	if err := svc.CheckStartInDataScope(ctx, tenant, id); err == nil {
		t.Fatal("a failed act-scope check must refuse the replay")
	}
}
