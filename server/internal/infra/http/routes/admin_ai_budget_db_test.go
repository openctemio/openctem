package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The monthly AI tokens of an organization in the console: any administrator
// reads them, who may set limits changes them, the change is in the admin audit
// log, holds from the next call on, and touches no other organization
// (docs/specs/ai-check-findings.md, R29).
func TestAdminAIBudget_Routes_DB(t *testing.T) {
	var budget *aitriage.BudgetService
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		budget = aitriage.NewBudgetService(postgres.NewAITriageBudgetRepository(db), aitriage.BudgetServiceConfig{Enabled: true, Strict: true, DefaultTokensPerMonth: 1000}, log)
		hs.AdminAIBudget = handler.NewAdminAIBudgetHandler(budget, postgres.NewAuditLogRepository(db), nil, log)
	})
	org, other := h.organization(0), h.organization(0)
	orgID, _ := shared.IDFromString(org)
	otherID, _ := shared.IDFromString(other)
	path := "/api/v1/admin/tenants/" + org + "/ai-budget"
	fits := func(id shared.ID, tokens int) bool {
		return budget.Check(context.Background(), id, tenant.AIPayerPlatform, tokens, true) == nil
	}

	if !fits(orgID, 500) || fits(orgID, 5000) {
		t.Fatal("the default holds before anything is set")
	}
	if err := budget.Record(context.Background(), orgID, tenant.AIPayerPlatform, 300); err != nil {
		t.Fatal(err)
	}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	code, body := reader.do(http.MethodGet, path, nil, true)
	if code != http.StatusOK || !strings.Contains(body, `"monthly_tokens":1000`) || !strings.Contains(body, `"used":300`) || !jsonHasBool(body, "set_by_administrator", false) {
		t.Fatalf("read: %d %s", code, body)
	}
	if code, _ := reader.do(http.MethodPut, path, map[string]any{"monthly_tokens": 9}, true); code != http.StatusForbidden {
		t.Fatalf("a read-only administrator set it: %d", code)
	}

	ops := h.newAdmin(admin.AdminRoleOpsAdmin)
	ops.verify()
	ops.closeStepUpWindow()
	if code, _ := ops.do(http.MethodPut, path, map[string]any{"monthly_tokens": 100000}, true); code != http.StatusUnauthorized || fits(orgID, 5000) {
		t.Fatalf("set without a fresh code: %d", code)
	}
	ops.autoStepUp = true
	for _, bad := range []any{-1, nil, "many", 1.5, int64(1) << 60} {
		if code, body := ops.do(http.MethodPut, path, map[string]any{"monthly_tokens": bad}, true); code != http.StatusBadRequest {
			t.Fatalf("%v: %d %s", bad, code, body)
		}
	}
	if code, body = ops.do(http.MethodPut, path, map[string]any{"monthly_tokens": 100000}, true); code != http.StatusOK ||
		!strings.Contains(body, `"monthly_tokens":100000`) || !strings.Contains(body, `"used":300`) || !jsonHasBool(body, "set_by_administrator", true) {
		t.Fatalf("set: %d %s", code, body)
	}
	if !fits(orgID, 5000) || fits(orgID, 99_900) {
		t.Fatal("it holds from the next call on, with what was used before")
	}
	if fits(otherID, 5000) {
		t.Fatal("another organization got the limit")
	}
	if found, row := h.auditRow("organization.ai_budget_set", org); !found || !strings.Contains(row, "100000") {
		t.Fatalf("audit: %v %s", found, row)
	}

	// On its own key the number does not apply, and the console is told so.
	h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source) VALUES ($1, 'own')`, org)
	if _, body = reader.do(http.MethodGet, path, nil, true); !jsonHasBool(body, "own_provider", true) {
		t.Fatalf("own key: %s", body)
	}
	if _, body = reader.do(http.MethodGet, "/api/v1/admin/tenants/"+other+"/ai-budget", nil, true); !jsonHasBool(body, "own_provider", false) {
		t.Fatalf("the other organization: %s", body)
	}
	h.exec(`DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, org)

	// 0 = no limit. Taken away: the default again.
	if code, body = ops.do(http.MethodPut, path, map[string]any{"monthly_tokens": 0}, true); code != http.StatusOK || !fits(orgID, 1_000_000_000) {
		t.Fatalf("no limit: %d %s", code, body)
	}
	if code, body = ops.do(http.MethodDelete, path, nil, true); code != http.StatusOK || fits(orgID, 5000) || !jsonHasBool(body, "set_by_administrator", false) {
		t.Fatalf("removed: %d %s", code, body)
	}
	if found, _ := h.auditRow("organization.ai_budget_removed", org); !found {
		t.Fatal("the removal is not in the audit log")
	}
	if code, _ := ops.do(http.MethodPut, "/api/v1/admin/tenants/"+shared.NewID().String()+"/ai-budget", map[string]any{"monthly_tokens": 5}, true); code != http.StatusNotFound {
		t.Fatalf("an organization that is not there: %d", code)
	}
	if code := h.raw(http.MethodGet, path, map[string]string{"Authorization": "Bearer " + h.tenantToken(org, "owner")}); code == http.StatusOK {
		t.Fatal("a token of the organization reaches the console route")
	}
}
