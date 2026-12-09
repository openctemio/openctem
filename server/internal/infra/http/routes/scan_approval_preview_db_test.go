package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// The approval preview reads a workflow's steps only when the workflow is
// the caller's organization's own or a shared system template. A workflow of
// another organization answers exactly what an id that names no
// workflow answers. Its own
// workflows and shared system templates still count.
func TestScanApprovalPreview_WorkflowLookup_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		repo := postgres.NewScanApprovalRepository(db)
		g := scangov.NewService(pol, ts, log)
		g.SetRequests(repo)
		g.SetApprovers(repo, nil)
		g.SetScans(scanapp.NewService(nil, postgres.NewScanWorkflowRepository(db), nil, nil,
			postgres.NewScanWorkflowStepRepository(db), nil, nil, nil, nil, nil, nil, log))
		sh := handler.NewScanHandler(nil, nil, nil, validator.New(), log)
		sh.SetApprovals(handler.NewScanApprovalHandler(g, log))
		hs.Scan = sh
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	owner := h.member(org, "owner")
	// The organization asks for an approval of any scan that runs sqlmap.
	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}',
		'{"mode":"on","rules":[{"id":"7c2a6e2f-7b9f-4a64-8e6b-2a4f2c3d4e5f","name":"sqlmap","enabled":true,"conditions":{"tools":["sqlmap"]},"requirement":{"approvals":1}}]}') WHERE id = $1`, org)

	workflow := func(tid string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO scan_workflows (id, tenant_id, name, description, is_active) VALUES ($1::uuid, $2, 'wf ' || $1::text, '', true)`, id, tid)
		h.exec(`INSERT INTO scan_workflow_steps (scan_workflow_id, step_key, name, description, step_order, tool) VALUES ($1, 'inject', 'inject', '', 0, 'sqlmap')`, id)
		return id
	}
	own, otherOrg, unknown := workflow(org), workflow(other), shared.NewID().String()
	// A shared system template (flagged and owned by the system tenant) is
	// usable by every organization. A row of another organization that
	// carries the flag is still that organization's own: not used here.
	// The platform row is inactive and removed afterwards: other packages'
	// tests list the active platform templates of the shared database.
	system := workflow(tenant.SystemTenantID)
	h.exec(`UPDATE scan_workflows SET is_system_template = true, is_active = false WHERE id = $1`, system)
	t.Cleanup(func() {
		h.exec(`DELETE FROM scan_workflow_steps WHERE scan_workflow_id = $1`, system)
		h.exec(`DELETE FROM scan_workflows WHERE id = $1`, system)
	})
	flaggedOther := workflow(other)
	h.exec(`UPDATE scan_workflows SET is_system_template = true WHERE id = $1`, flaggedOther)

	preview := func(wf string) (map[string]any, string) {
		body := h.expect(owner, http.MethodPost, "/api/v1/scans/approval-preview",
			`{"scan_type":"workflow","scan_workflow_id":"`+wf+`","targets":["app.example.com"]}`, http.StatusOK)
		var out map[string]any
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("preview body: %v %s", err, body)
		}
		return out, body
	}

	if got, body := preview(own); got["required"] != true {
		t.Fatalf("the organization's own workflow runs sqlmap and needs an approval: %s", body)
	}
	if got, body := preview(system); got["required"] != true {
		t.Fatalf("a system template's steps count: %s", body)
	}
	gotOther, otherBody := preview(otherOrg)
	_, unknownBody := preview(unknown)
	if gotOther["required"] != false {
		t.Fatalf("a workflow of another organization is not used: %s", otherBody)
	}
	if _, flaggedBody := preview(flaggedOther); flaggedBody != unknownBody {
		t.Fatalf("a flagged workflow of another organization answers like an unknown id:\nflagged %s\nunknown %s", flaggedBody, unknownBody)
	}
	if otherBody != unknownBody {
		t.Fatalf("a workflow of another organization answers differently from an unknown id:\nother %s\nunknown %s", otherBody, unknownBody)
	}
}
