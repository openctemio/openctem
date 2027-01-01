package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	automationsvc "github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type wfAITold struct {
	admin shared.ID
	told  []notificationdom.NotificationParams
}

func (a *wfAITold) ActiveAdminIDs(context.Context, shared.ID) ([]shared.ID, error) {
	return []shared.ID{a.admin}, nil
}

func (a *wfAITold) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	a.told = append(a.told, p)
	return nil
}

type wfAIAsked struct{ n int }

func (a *wfAIAsked) Execute(context.Context, *automationsvc.ActionInput) (map[string]any, error) {
	a.n++
	return map[string]any{"triggered": true}, nil
}

// docs/specs/automation-ai-step.md R4, R5: a live automation that worked before its AI
// step needed ai_triage:trigger. Its page says why the step is refused, the operator's
// check counts it, the administrators hear of it at the first refused run, and giving
// the permission or taking the automation over repairs it.
func TestWorkflowOwnerMayNotAskTheAI_DB(t *testing.T) {
	f := newWFDB(t)
	told, asked := &wfAITold{admin: shared.MustIDFromString(f.admin)}, &wfAIAsked{}
	f.executor.SetAdminNotice(told, told)
	f.executor.RegisterActionHandler(automationdom.ActionTypeTriggerAITriage, asked)
	f.stepUp.set(f.admin, true)
	f.stepUp.set(f.operator, true)
	repo := postgres.NewAutomationRepository(&postgres.DB{DB: f.raw})
	count := func() int {
		t.Helper()
		n, err := postgres.CountAIAutomationsRefused(f.ctx, f.raw)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	// The console's organization list filtered to the same refusals.
	listed := func(tenantID string) bool {
		t.Helper()
		orgs, _, err := postgres.NewAdminOrganizationRepository(&postgres.DB{DB: f.raw}).
			ListOrganizations(f.ctx, admin.OrganizationFilter{AIRefused: true, Search: f.slug(tenantID), Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(orgs, func(o *admin.Organization) bool { return o.ID.String() == tenantID })
	}
	wf := f.create(`[{"node_key":"t","node_type":"trigger","name":"t","config":{"trigger_type":"finding_created"}},
		{"node_key":"a","node_type":"action","name":"Ask","config":{"action_type":"trigger_ai_triage","action_config":{}}}]`,
		`[{"source_node_key":"t","target_node_key":"a"}]`)
	id := map[string]string{"id": wf}
	problem := func() WorkflowOwnerProblem {
		t.Helper()
		_, b := f.call(f.h.GetWorkflow, f.as(f.admin, http.MethodGet, "", id))
		var d WorkflowResponse
		if err := json.Unmarshal([]byte(b), &d); err != nil || d.ID != wf {
			t.Fatalf("detail = %s %v", b, err)
		}
		if d.OwnerProblem == nil {
			return WorkflowOwnerProblem{}
		}
		return *d.OwnerProblem
	}

	// Who may not ask the AI cannot publish such an automation.
	if s, b := f.call(f.h.Publish, f.as(f.operator, http.MethodPost, `{}`, id)); s != http.StatusForbidden {
		t.Fatalf("publish without ai_triage:trigger = %d %s", s, b)
	}
	if s, b := f.call(f.h.Publish, f.as(f.admin, http.MethodPost, `{}`, id)); s != http.StatusOK {
		t.Fatalf("publish = %d %s", s, b)
	}
	f.exec(`UPDATE automations SET is_active = TRUE WHERE id = $1`, wf)
	if p := problem(); p != (WorkflowOwnerProblem{}) || count() != before {
		t.Fatalf("an administrator owns it: %+v, %d counted", p, count()-before)
	}
	if listed(f.tenantA) || listed(f.tenantB) {
		t.Fatal("nothing is refused yet, an organization is listed")
	}

	// The rule as it was before: owned by the operator, without the permission.
	f.exec(`UPDATE automations SET created_by = $2 WHERE id = $1`, wf, f.operator)
	want := WorkflowOwnerProblem{Reason: "lacks_permission", Permission: "ai:work:assign", NodeKey: "a", StepName: "Ask"}
	if p := problem(); p != want || count() != before+1 {
		t.Fatalf("problem = %+v, %d counted", p, count()-before)
	}
	if !listed(f.tenantA) || listed(f.tenantB) {
		t.Fatalf("listed: A=%v B=%v, want only A", listed(f.tenantA), listed(f.tenantB))
	}
	for range 2 {
		if s := f.execute(f.eventRun(wf, f.fIn).ID); s != "failed" {
			t.Fatalf("run = %s", s)
		}
	}
	if len(told.told) != 1 || told.told[0].Message.Code != "automation.owner_lacks_permission" || asked.n != 0 {
		t.Fatalf("%d notices, %d questions", len(told.told), asked.n)
	}
	if first, err := repo.MarkOwnerRefused(f.ctx, shared.MustIDFromString(f.tenantB), shared.MustIDFromString(wf)); err != nil || first {
		t.Fatalf("another organization marked it: %v %v", first, err)
	}

	// The permission is given.
	f.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, 'ai_triage:trigger')`, f.operatorRole)
	if p := problem(); p != (WorkflowOwnerProblem{}) || count() != before {
		t.Fatalf("repaired: %+v, %d counted", p, count()-before)
	}
	if s := f.execute(f.eventRun(wf, f.fIn).ID); s != "completed" || asked.n != 1 {
		t.Fatalf("run = %s, %d questions", s, asked.n)
	}

	// The same right under its new name, as a later release stores it.
	f.exec(`INSERT INTO permissions (id, module_id, name, description, is_active)
		SELECT 'ai:work:assign', module_id, name, description, is_active FROM permissions WHERE id = 'ai_triage:trigger'
		ON CONFLICT (id) DO NOTHING`)
	f.exec(`UPDATE role_permissions SET permission_id = 'ai:work:assign' WHERE role_id = $1 AND permission_id = 'ai_triage:trigger'`, f.operatorRole)
	if p := problem(); p != (WorkflowOwnerProblem{}) || count() != before {
		t.Fatalf("under the new name: %+v, %d counted", p, count()-before)
	}
	f.exec(`UPDATE role_permissions SET permission_id = 'ai_triage:trigger' WHERE role_id = $1 AND permission_id = 'ai:work:assign'`, f.operatorRole)

	// Without an owner nobody else's rights are used, and it is a new refusal.
	f.exec(`UPDATE automations SET created_by = NULL WHERE id = $1`, wf)
	if p := problem(); p.Reason != "no_owner" || count() != before+1 {
		t.Fatalf("no owner: %+v, %d counted", p, count()-before)
	}
	if s := f.execute(f.eventRun(wf, f.fIn).ID); s != "failed" || asked.n != 1 {
		t.Fatalf("run = %s, %d questions", s, asked.n)
	}
	if len(told.told) != 2 || told.told[1].Message.Code != "automation.owner_missing" {
		t.Fatalf("%d notices", len(told.told))
	}

	// A new owner forgets the mark.
	if err := repo.SetOwner(f.ctx, shared.MustIDFromString(f.tenantA), shared.MustIDFromString(wf), shared.MustIDFromString(f.admin)); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByTenantAndID(f.ctx, shared.MustIDFromString(f.tenantA), shared.MustIDFromString(wf))
	if err != nil || got.OwnerRefusedAt != nil {
		t.Fatalf("mark = %+v %v", got, err)
	}
}

// slug is the organization's slug, to search the console list for it.
func (f *wfDB) slug(tenantID string) string {
	f.t.Helper()
	var slug string
	if err := f.raw.QueryRowContext(f.ctx, `SELECT slug FROM tenants WHERE id = $1`, tenantID).Scan(&slug); err != nil {
		f.t.Fatal(err)
	}
	return slug
}
