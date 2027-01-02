package finding

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// controlledOnlyRepo has no List: reading every open finding page by page
// does not finish for a large organization.
type controlledOnlyRepo struct {
	vulnerability.FindingRepository
	open     int64
	findings []*vulnerability.Finding
}

func (r controlledOnlyRepo) Count(context.Context, vulnerability.FindingFilter) (int64, error) {
	return r.open, nil
}

func (r controlledOnlyRepo) ListOpenIDsOnControlledAssets(context.Context, shared.ID) ([]shared.ID, error) {
	ids := make([]shared.ID, 0, len(r.findings))
	for _, f := range r.findings {
		ids = append(ids, f.ID())
	}
	return ids, nil
}

func (r controlledOnlyRepo) GetByIDs(context.Context, shared.ID, []shared.ID) ([]*vulnerability.Finding, error) {
	return r.findings, nil
}

type oneAsset struct {
	asset.Repository
	a *asset.Asset
}

func (r oneAsset) GetByID(context.Context, shared.ID, shared.ID) (*asset.Asset, error) {
	return r.a, nil
}

func TestControlLoweringPreview_ReadsOnlyControlledAssets(t *testing.T) {
	f, a := criticalReachableFinding(t, testTenant)
	repo := controlledOnlyRepo{open: 40, findings: []*vulnerability.Finding{f}}
	svc := NewPriorityClassificationService(repo, oneAsset{a: a}, nil, nil, stubRuleRepo{}, &recordingAudit{}, logger.NewNop())
	svc.SetControlLookup(&stubControlLookup{assetID: a.ID(), reduction: 0.5})

	got, err := svc.PreviewControlLowering(context.Background(), testTenant, nil)
	if err != nil {
		t.Fatalf("PreviewControlLowering: %v", err)
	}
	if got.OpenFindings != 40 || got.Raised != 1 || got.ToP1 != 1 {
		t.Fatalf("impact %+v", *got)
	}
}
