package finding

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Both places that build a request (the first try and the one after a
// decision that could not be made alone) keep who it was made through.
func TestNewRequestKeepsTheApplication(t *testing.T) {
	end := time.Now().Add(time.Hour)
	a := newRequest(shared.NewID(), shared.NewID(), shared.NewID(), RequestApprovalInput{
		RequestedStatus: "accepted", Justification: "why", RequestedVia: "Some client",
	}, vulnerability.ClosureReasonRiskAccepted, &end, policyEvaluation{}, time.Now())
	if a.RequestedVia != "Some client" || !a.IsAIApplicationRequest() || a.ClosureReason != vulnerability.ClosureReasonRiskAccepted || a.ExpiresAt == nil {
		t.Errorf("request: %+v", a)
	}
}
