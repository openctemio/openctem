package handler

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type shortReader struct{ short *suppression.FindingShortfall }

func (r shortReader) ShortOn(context.Context, shared.ID, shared.ID, suppression.FindingMatch) (*suppression.FindingShortfall, error) {
	return r.short, nil
}

// Every reader of an open finding learns that an approval is missing; which
// exception it is, only who may read exceptions.
func TestFindingDetail_ExceptionShortOfApproval(t *testing.T) {
	tenantID := shared.NewID()
	rule, err := suppression.NewRule(tenantID, "Vendored code", suppression.SuppressionTypeFalsePositive, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	h := &VulnerabilityHandler{logger: logger.NewNop()}
	h.SetExceptionReader(shortReader{&suppression.FindingShortfall{Rule: rule, Has: approvalpolicy.TierSingle, Needs: approvalpolicy.TierPeer}})
	f, err := vulnerability.NewFinding(tenantID, shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	reader := context.WithValue(context.Background(), middleware.PermissionsKey, []string{permission.FindingsRead.String()})
	var resp FindingResponse
	h.enrichFindingWithException(reader, f, &resp)
	if s := resp.ApprovalShort; s == nil || s.RuleID != "" || s.RuleName != "" || s.Has != "single" || s.Needs != "peer" {
		t.Fatalf("without the right to read exceptions: %+v", s)
	}
	reader = context.WithValue(context.Background(), middleware.PermissionsKey, []string{permission.SuppressionsRead.String()})
	resp = FindingResponse{}
	h.enrichFindingWithException(reader, f, &resp)
	if s := resp.ApprovalShort; s == nil || s.RuleID != rule.ID().String() || s.RuleName != "Vendored code" {
		t.Fatalf("with it: %+v", s)
	}
	if err := f.ApplyPlatformTransition(vulnerability.FindingStatusFalsePositive, "suppressed"); err != nil {
		t.Fatal(err)
	}
	resp = FindingResponse{}
	h.enrichFindingWithException(reader, f, &resp)
	if resp.ApprovalShort != nil {
		t.Fatal("a closed finding has nothing waiting")
	}
}
