package finding

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A compensating control on the asset does not change the priority
// (docs/specs/compensating-controls-and-priority.md).
func TestControl_NeverLowersPriority(t *testing.T) {
	f, a := criticalReachableFinding(t, testTenant)
	svc := newControlSvc()
	svc.SetControlLookup(&stubControlLookup{assetID: a.ID(), reduction: 1})

	if err := svc.ClassifyFinding(context.Background(), testTenant, f, a); err != nil {
		t.Fatalf("ClassifyFinding: %v", err)
	}
	if got := f.PriorityClass(); got == nil || *got != vulnerability.PriorityP1 {
		t.Fatalf("a control must not lower the priority, got %v (%s)", got, f.PriorityClassReason())
	}
}
