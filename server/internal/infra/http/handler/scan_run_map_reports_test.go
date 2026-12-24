package handler

import (
	"testing"

	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
)

// A finished step stays finished and says how many of its reports could not be
// saved.
func TestRunMapNode_ReportsNotSaved(t *testing.T) {
	var n RunMapNode
	fillNodeFromStepRun(&n, &scanrundom.StepRun{Status: scanrundom.StepRunStatusCompleted, ReportsNotSaved: 2}, false)
	if n.ReportsNotSaved != 2 || n.State != "succeeded" {
		t.Fatalf("state %q, %d reports not saved; want succeeded and 2", n.State, n.ReportsNotSaved)
	}
}
