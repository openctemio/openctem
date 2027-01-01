package cirun

// The secrets an upload stored are announced even when a later step of
// applying the report fails: a retry sees them as old.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type lateFailRepo struct {
	slotRepo
	gap, record, clear error
}

func (r *lateFailRepo) RecordRunCoverageGap(context.Context, shared.ID, shared.ID) error {
	return r.gap
}
func (r *lateFailRepo) RecordRunReport(context.Context, shared.ID, shared.ID, []string) error {
	return r.record
}
func (r *lateFailRepo) ClearCarriedCapabilities(context.Context, shared.ID, shared.ID, cirun.ToolLabel) error {
	return r.clear
}
func (r *lateFailRepo) FindingsByFingerprints(context.Context, shared.ID, shared.ID, []string) ([]cirun.RunFinding, error) {
	return []cirun.RunFinding{{ID: shared.NewID(), FindingType: "secret", Source: "secret", Status: "new", RuleID: "aws-access-token"}}, nil
}

type storesOne struct{}

func (storesOne) IngestForCIRun(context.Context, shared.ID, shared.ID, string, *ctis.Report, bool) (*ingest.Output, error) {
	return &ingest.Output{SightedFingerprints: []string{"fp"}}, nil
}

type oneNewSecret struct{ calls int }

func (r *oneNewSecret) Raise(context.Context, *cirun.Run, []cirun.RunFinding, time.Time, []shared.ID) int {
	r.calls++
	return 1
}

func TestApplyReport_StoredSecretsAreAnnouncedWhenALaterStepFails(t *testing.T) {
	down := errors.New("database down")
	for name, repo := range map[string]*lateFailRepo{
		"coverage gap":         {gap: down},
		"record run findings":  {record: down},
		"run already judged":   {record: cirun.ErrRunEvaluated},
		"carried capabilities": {clear: down},
	} {
		t.Run(name, func(t *testing.T) {
			run := &cirun.Run{ID: shared.NewID(), TenantID: shared.NewID(), Repository: "github.com/acme/api", Branch: "main", CommitSHA: "abc"}
			raised := &oneNewSecret{}
			s := &Service{repo: repo, ingester: storesOne{}, log: logger.NewNop(), now: time.Now, secrets: raised}
			report := &ctis.Report{Tool: &ctis.Tool{Name: "gitleaks"}, Findings: []ctis.Finding{{Type: ctis.FindingTypeSecret}}}
			n := 0
			if _, err := s.applyReport(context.Background(), run, report, &n); err == nil {
				t.Fatal("the failing step must still fail the attempt")
			}
			if n != 1 || raised.calls != 1 {
				t.Errorf("new secrets = %d after %d raises, want 1 and 1", n, raised.calls)
			}
		})
	}
}
