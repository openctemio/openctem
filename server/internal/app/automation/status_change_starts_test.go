package automation

import (
	"context"
	"testing"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Only a live automation on a status change counts, with its own filter, and
// none while the module is off.
func TestStatusChangeStarts(t *testing.T) {
	const changed = automationdom.TriggerTypeFindingStatusChanged
	tenant := shared.NewID()
	high, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "f")
	if err != nil {
		t.Fatal(err)
	}
	critical := map[string]any{"severity_filter": []any{"critical"}}
	for name, c := range map[string]struct {
		on       automationdom.TriggerType
		filter   map[string]any
		mode     automationdom.Mode
		off      bool
		any, one bool
	}{
		"live":            {on: changed, mode: automationdom.ModeLive, any: true, one: true},
		"another finding": {on: changed, filter: critical, mode: automationdom.ModeLive, any: true},
		"only simulated":  {on: changed, mode: automationdom.ModeSimulate},
		"module off":      {on: changed, mode: automationdom.ModeLive, off: true},
	} {
		wf := newWorkflow(tenant, c.on, c.filter)
		wf.Mode = c.mode
		d := newTestDispatcher(&fakeWorkflowRepo{byTenant: map[shared.ID][]*automationdom.Workflow{tenant: {wf}}}, &triggerRecorder{})
		d.SetModuleGuard(workflowsOff{tenant.String(): c.off})
		for of, want := range map[*vulnerability.Finding]bool{nil: c.any, high: c.one} {
			var findings []*vulnerability.Finding
			if of != nil {
				findings = append(findings, of)
			}
			if got, err := d.StatusChangeStarts(context.Background(), tenant, findings); err != nil || got != want {
				t.Errorf("%s, a finding given %v: %v, %v", name, of != nil, got, err)
			}
		}
	}
}
