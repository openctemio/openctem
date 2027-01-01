package finding

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sla"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// severityStore is the finding store a severity change uses.
type severityStore struct {
	vulnerability.FindingRepository
	f *vulnerability.Finding
}

func (s severityStore) GetByID(context.Context, shared.ID, shared.ID) (*vulnerability.Finding, error) {
	return s.f, nil
}

func (s severityStore) SaveSeverityDecision(context.Context, *vulnerability.Finding, vulnerability.Severity, bool) error {
	return nil
}

// windowByClass gives P1 five days and any other class fifteen.
type windowByClass struct{}

func (windowByClass) CalculateSLADeadlineForPriority(_ context.Context, _, _, class string,
	_ vulnerability.Severity, from time.Time,
) (time.Time, error) {
	days := 15
	if class == "P1" {
		days = 5
	}
	return from.Add(time.Duration(days) * 24 * time.Hour), nil
}

// A severity change recomputes the class and the deadline at once. A capped
// version match stays at P2 through it, so its deadline is not pulled in.
func TestSeverityChange_CappedMatchKeepsDeadline(t *testing.T) {
	tenantID := shared.NewID()
	f, a := cappedMatch(t, tenantID)
	f.SetPriorityClassification(vulnerability.PriorityP2, vulnerability.PotentialCapReason)
	recorded := time.Now().UTC().Add(14 * 24 * time.Hour)
	f.SetSLADeadline(recorded)

	pub := &changeRecorder{}
	svc := &VulnerabilityService{findingRepo: severityStore{f: f}, assetRepo: &explainAssetRepo{a: a}, logger: logger.NewNop()}
	svc.SetPriorityClassifier(newCapSvc(emptyKEV{}, stubAuditRepo{}, pub))
	svc.SetSLAApplier(sla.NewApplier(windowByClass{}))

	if _, err := svc.ChangeFindingSeverity(context.Background(), ChangeSeverityInput{
		TenantID: tenantID.String(), FindingID: f.ID().String(), ActorID: shared.NewID().String(),
		Severity: "high", Reason: "reachable from the internet on www.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	if got := classOf(t, f); got != "P2" {
		t.Errorf("class = %s, want P2", got)
	}
	if got := f.SLADeadline(); got == nil || !got.Equal(recorded) {
		t.Errorf("deadline = %v, want the recorded %v", got, recorded)
	}
	if n := len(pub.ids); n != 0 {
		t.Errorf("priority events = %d, want 0", n)
	}
}
