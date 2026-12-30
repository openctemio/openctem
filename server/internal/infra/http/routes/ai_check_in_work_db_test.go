package routes

// The read of a finding's AI triage also says where a large AI work stands with
// the finding (docs/specs/ai-check-findings.md), so a page that reads it asks
// nothing more. The same rules as GET /findings/{id}/ai-check.

import (
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestAITriageRead_SaysTheLargeWork_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		aiCheckHandlers(hs, db, &takesAll{})
		log := logger.NewNop()
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		svc.SetDataScope(reachScopes(db))
		svc.SetAISettingsRepository(postgres.NewTenantAISettingsRepository(db))
		svc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		hs.AITriage = handler.NewAITriageHandler(svc, log)
		hs.AITriage.SetWorks(hs.AICheck)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := &aiCheckHarness{authzPolicyHarness: newChangeAuditHarness(t)}
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	starter := h.person(org, []string{a1, a2}, checkPerms...)
	colleague := h.person(org, []string{a1, a2}, "findings:read")
	id := h.start(starter, f1)

	type inWork struct {
		State   string `json:"state"`
		CheckID string `json:"check_id"`
	}
	read := func(u policyUser, finding string) (string, *inWork) {
		var out struct {
			Status string  `json:"status"`
			InWork *inWork `json:"in_work"`
		}
		h.into(h.expect(u, http.MethodGet, "/api/v1/findings/"+finding+"/ai-triage", "", http.StatusOK), &out)
		return out.Status, out.InWork
	}

	// Prepared: the work does not ask yet.
	if _, w := read(starter, f1); w != nil {
		t.Fatalf("before the start: %+v", w)
	}
	h.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, id)
	h.exec(`WITH q AS (INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, state)
			VALUES (gen_random_uuid(), $1, $2, 'q', 1, 'waiting') RETURNING id)
		UPDATE ai_check_findings SET question_id = q.id, kind = 'web' FROM q WHERE check_id = $1 AND finding_id = $3`, id, org, f1)

	// Never triaged on its own: the answer has no result and says the work.
	if status, w := read(starter, f1); status != "" || w == nil || w.State != "waiting" || w.CheckID != id {
		t.Fatalf("starter: %q %+v", status, w)
	}
	// SECURITY: whoever may read the finding sees the state, not whose work.
	if _, w := read(colleague, f1); w == nil || w.State != "waiting" || w.CheckID != "" {
		t.Fatalf("colleague: %+v", w)
	}
	if _, w := read(h.person(org, nil, checkPerms...), f1); w != nil {
		t.Fatalf("outside the scope: %+v", w)
	}
	if _, w := read(starter, f2); w != nil {
		t.Fatalf("in no work: %+v", w)
	}
	// Beside an earlier result of the finding.
	h.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, llm_model)
		VALUES (gen_random_uuid(), $1, $2, 'bulk', 'completed', 'model-a')`, org, f1)
	if status, w := read(colleague, f1); status != "completed" || w == nil || w.State != "waiting" {
		t.Fatalf("with a result: %q %+v", status, w)
	}
}
