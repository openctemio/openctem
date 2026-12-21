package handler

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The policy change audit diff carries the create-from status, and a
// policy stored before the field existed reads as "new".
func TestPolicyAuditView_CreateFromStatus(t *testing.T) {
	p := ticketpolicy.Default()
	p.CreateFromStatus = vulnerability.FindingStatusConfirmed
	if got := policyAuditView(p)["create_from_status"]; got != "confirmed" {
		t.Fatalf("audit create_from_status = %v", got)
	}
	if got := policyAuditView(ticketpolicy.Policy{MinSeverity: "high"})["create_from_status"]; got != "new" {
		t.Fatalf("empty create_from_status audited as %v, want new", got)
	}
	req := TicketCreatePolicyRequest{MinSeverity: "high", CreateFromStatus: "in_progress"}
	if req.policy().CreateFromStatus != vulnerability.FindingStatusInProgress {
		t.Fatalf("request policy %+v", req.policy())
	}
}
