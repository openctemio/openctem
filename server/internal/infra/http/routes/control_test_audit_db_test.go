package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Recording the result of a control test is in the audit log with the old and
// the new status; the evidence itself is not copied there.
func TestControlTestResult_IsAudited_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		sh := handler.NewSimulationHandler(compliance.NewSimulationService(postgres.NewSimulationRepository(db), postgres.NewControlTestRepository(db), log), log)
		sh.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		hs.Simulation = sh
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	member, reader, outsider := h.member(org, "admin"), h.member(org, "member"), h.member(other, "owner")
	h.customRoleMember(reader, org, permission.PentestRead)
	h.mintToken(&reader, org)
	id := uuid.NewString()
	h.exec(`INSERT INTO control_tests (id, tenant_id, name, framework, control_id, status) VALUES ($1, $2, 'Firewall blocks', 'custom', 'C1', 'fail')`, id, org)
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM control_tests WHERE id = $1`, id)
	})
	path := "/api/v1/control-tests/" + id + "/result"
	h.expect(reader, http.MethodPatch, path, `{"status":"pass"}`, http.StatusForbidden)
	h.expect(outsider, http.MethodPatch, path, `{"status":"pass"}`, http.StatusNotFound)
	h.expect(member, http.MethodPatch, path, `{"status":"nonsense"}`, http.StatusBadRequest)
	if n := len(h.auditRows(org, "control_test.")) + len(h.auditRows(other, "control_test.")); n != 0 {
		t.Fatalf("refused results recorded %d times", n)
	}
	h.expect(member, http.MethodPatch, path, `{"status":"pass","evidence":"private evidence text"}`, http.StatusOK)
	rows := h.auditRows(org, "control_test.result_recorded")
	if len(rows) != 1 || rows[0].actor != member.id || rows[0].resourceID != id {
		t.Fatalf("recorded %+v", rows)
	}
	var raw string
	if err := h.db.QueryRowContext(context.Background(), `SELECT row_to_json(a)::text FROM audit_logs a WHERE tenant_id = $1 AND action = 'control_test.result_recorded'`, org).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"fail"`) || !strings.Contains(raw, `"pass"`) || strings.Contains(raw, "private evidence text") {
		t.Fatalf("entry %s, want the old and new status and no evidence", raw)
	}
}
