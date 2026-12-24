package finding

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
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
