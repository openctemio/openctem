package routes

import (
	"encoding/csv"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Scenario 35 of docs/specs/ai-check-findings.md: the export has the rows the
// reader may open, of the trial that nobody has judged only that there is an answer,
// and no cell that runs as a formula.
func TestAICheckRoutes_Export_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	f3, a3 := h.scopedFinding(org)
	h.exec(`UPDATE findings SET title = '=HYPERLINK("http://example.com")' WHERE id = $1`, f1)
	perms := append([]string{"findings:export"}, checkPerms...)
	starter := h.person(org, []string{a1, a2, a3}, perms...)
	id := h.start(starter, f1, f2, f3)
	h.answer(id, f1, "real", false)
	h.answer(id, f2, "real", false)
	h.answer(id, f3, "likely_false_positive", true)
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, starter.id, a2)
	run := uuid.NewString()
	h.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, llm_model) VALUES ($1, $2, $3, 'bulk', 'completed', 'model-a')`, run, org, f1)
	h.exec(`INSERT INTO ai_triage_verdicts (run_id, tenant_id, verdict, reasons)
		VALUES ($1, $2, 'real', '[{"text":"first reason","quote":"sent-1"},{"text":"second reason","quote":"sent-2"}]')`, run, org)
	h.exec(`UPDATE ai_check_findings SET run_id = $3 WHERE check_id = $1 AND finding_id = $2`, id, f1, run)
	path := aiChecksPath + "/" + id + "/export"

	h.expect(h.person(org, []string{a1}, checkPerms...), http.MethodGet, path, "", http.StatusForbidden) // no findings:export
	h.expect(h.person(org, []string{a1}, perms...), http.MethodGet, path, "", http.StatusNotFound)       // not their check
	h.expect(h.member(h.tenant(), "admin"), http.MethodGet, path, "", http.StatusNotFound)
	body := h.expect(starter, http.MethodGet, path, "", http.StatusOK)
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("%v %s", err, body)
	}
	row, held := map[string]string{}, map[string]string{}
	for i, name := range rows[0] {
		row[name], held[name] = rows[1][i], rows[2][i]
	}
	if held["finding_id"] != f3 || held["why"] != "held_back" || held["answer"]+held["reasons"]+held["model"]+held["answered_at"]+held["decision"] != "" || held["ai_generated"] != "false" ||
		strings.Contains(body, "likely_false_positive") {
		t.Fatalf("%v", held)
	}
	if row["finding_id"] != f1 || row["answer"] != "real" || row["ai_generated"] != "true" || !strings.HasPrefix(row["title"], "'=") {
		t.Fatalf("%v", row)
	}
	if row["reasons"] != "first reason\nsecond reason" || row["model"] != "model-a" || strings.Contains(body, "sent-") {
		t.Fatalf("every reason, no quote: %v", row)
	}
	if n := h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'data.exported'`, org); n != 1 {
		t.Fatalf("%d audit entries", n)
	}
}
