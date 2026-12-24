package finding

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type changeRecorder struct{ ids []shared.ID }

func (r *changeRecorder) Publish(_ context.Context, ev PriorityChangeEvent) error {
	r.ids = append(r.ids, ev.FindingID)
	return nil
}

// The classes are set at once; the changes are announced later, and only for
// the findings the caller keeps.
func TestEnrichAndClassifyQuietly_AnnouncesOnlyWhatIsKept(t *testing.T) {
	tenantID := shared.NewID()
	f1, a := highInternalFinding(t, tenantID)
	f2, err := vulnerability.NewFinding(tenantID, a.ID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "other")
	if err != nil {
		t.Fatal(err)
	}
	pub := &changeRecorder{}
	svc := newFeedSvc(nil, pub)
	announce, err := svc.EnrichAndClassifyQuietly(context.Background(), tenantID, []*vulnerability.Finding{f1, f2},
		map[shared.ID]*asset.Asset{a.ID(): a})
	if err != nil {
		t.Fatal(err)
	}
	if f1.PriorityClass() == nil || f2.PriorityClass() == nil || len(pub.ids) != 0 {
		t.Fatalf("classes %v %v, announced early %v", f1.PriorityClass(), f2.PriorityClass(), pub.ids)
	}
	announce(context.Background(), func(f *vulnerability.Finding) bool { return f.ID() == f2.ID() })
	if len(pub.ids) != 1 || pub.ids[0] != f2.ID() {
		t.Fatalf("announced %v, want only %s", pub.ids, f2.ID())
	}
}

type downKEV struct{ emptyKEV }

func (downKEV) GetByCVEIDs(context.Context, []string) (map[string]KEVData, error) {
	return nil, errors.New("down")
}

// A source that cannot be read leaves the findings classified, and says that
// the class may be too low; the batch call goes on as before.
func TestEnrichAndClassifyQuietly_SourceNotRead(t *testing.T) {
	tenantID := shared.NewID()
	f, a := highInternalFinding(t, tenantID)
	svc := NewPriorityClassificationService(nil, nil, emptyEPSS{}, downKEV{}, stubRuleRepo{}, stubAuditRepo{}, logger.NewNop())
	fs, assets := []*vulnerability.Finding{f}, map[shared.ID]*asset.Asset{a.ID(): a}
	announce, err := svc.EnrichAndClassifyQuietly(context.Background(), tenantID, fs, assets)
	if !errors.Is(err, vulnerability.ErrPriorityIncomplete) || announce == nil || f.PriorityClass() == nil {
		t.Fatalf("class %v, announce set %v, %v", f.PriorityClass(), announce != nil, err)
	}
	if err := svc.EnrichAndClassifyBatch(context.Background(), tenantID, fs, assets); err != nil {
		t.Fatalf("batch: %v", err)
	}
}
