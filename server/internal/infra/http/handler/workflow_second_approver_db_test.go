package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// secondApproverSwitch is the organization's "high-risk automations need a
// second person" switch.
type secondApproverSwitch struct{ on bool }

func (s secondApproverSwitch) HighRiskSecondApprover(context.Context, shared.ID) bool { return s.on }

// A high-risk version goes live when its publisher re-verified and the
// organization does not ask for a second person (the default, research note
// 549 OD-7); with the switch on it waits for a second publisher; publishing
// still needs the re-verification of its class either way.
func TestWorkflowPublishGate_SecondApproverSwitch_DB(t *testing.T) {
	f := newWFDB(t)
	chain := func(tag string) string {
		return `[{"node_key":"t","node_type":"trigger","name":"t","config":{"trigger_type":"finding_created","trigger_config":{"allow_automation_triggers":true}}},
			{"node_key":"a","node_type":"action","name":"a","config":{"action_type":"add_tags","action_config":{"tags":["` + tag + `"]}}}]`
	}
	edges := `[{"source_node_key":"t","target_node_key":"a"}]`
	publish := func(wf string) (int, string) {
		return f.call(f.h.Publish, f.as(f.admin, http.MethodPost, `{}`, map[string]string{"id": wf}))
	}

	f.svc.SetSecondApproverPolicy(secondApproverSwitch{on: false})
	wf := f.create(chain("alone"), edges)
	if s, b := publish(wf); s != http.StatusForbidden {
		t.Fatalf("high-risk publish without re-verification = %d %s, want 403", s, b)
	}
	f.stepUp.set(f.admin, true)
	defer f.stepUp.set(f.admin, false)
	s, b := publish(wf)
	if s != http.StatusOK {
		t.Fatalf("high-risk publish, switch off = %d %s, want 200 (live)", s, b)
	}
	_, body := f.call(f.h.GetWorkflow, f.as(f.admin, http.MethodGet, "", map[string]string{"id": wf}))
	var d WorkflowResponse
	_ = json.Unmarshal([]byte(body), &d)
	if d.Mode != "live" || d.PublishedVersion == nil || d.PublishedVersion.RiskClass != "high" {
		t.Fatalf("after publish with the switch off: mode %s version %+v", d.Mode, d.PublishedVersion)
	}

	f.svc.SetSecondApproverPolicy(secondApproverSwitch{on: true})
	wf2 := f.create(chain("second"), edges)
	if s, b := publish(wf2); s != http.StatusAccepted {
		t.Fatalf("high-risk publish, switch on = %d %s, want 202 (waits)", s, b)
	}
}
