package audit_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A row of an earlier version holds a secret. Reading it hides the secret, but
// neither the stored row nor its hash changes, and the check of the chain runs
// on what is stored: the row stays intact. A new row is masked before it is
// hashed, so it verifies as it is stored.
func TestDBChain_MaskedValuesStayIntact(t *testing.T) {
	ctx := context.Background()
	db := openAuditDB(t)
	svc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
	tenant, actor := seedRebaselineTenant(ctx, t, db)
	oldSecret, newSecret := "Xq7Rm2"+"Lp9Vt4", "Hd3Kw8"+"Zb5Nc1"

	if _, err := db.ExecContext(ctx, `
		INSERT INTO audit_logs (tenant_id, actor_id, action, resource_type, resource_id, result, severity, message, changes)
		VALUES ($1, $2, 'integration.updated', 'integration', 'i-1', 'success', 'medium', 'Integration updated',
		        jsonb_build_object('before', jsonb_build_object('config', jsonb_build_object('accessKey', $3::text)),
		                           'after', jsonb_build_object('config', jsonb_build_object('accessKey', $3::text || '2'), 'role', 'member')))`,
		tenant.String(), actor.String(), oldSecret); err != nil {
		t.Fatal(err)
	}
	stored := func() (row, hash string) {
		if err := db.QueryRowContext(ctx, `SELECT audit_log_row_payload(l), c.hash FROM audit_logs l JOIN audit_log_chain c ON c.audit_log_id = l.id
			WHERE l.tenant_id = $1 AND l.resource_id = 'i-1'`, tenant.String()).Scan(&row, &hash); err != nil {
			t.Fatal(err)
		}
		return row, hash
	}
	row, hash := stored()
	if !strings.Contains(row, oldSecret) {
		t.Fatalf("the old row does not hold the secret: %s", row)
	}

	ev := auditapp.NewSuccessEvent(auditdom.ActionIntegrationUpdated, auditdom.ResourceTypeIntegration, "i-2").
		WithChanges(auditdom.NewChanges().Set("config", map[string]any{"accessKey": newSecret}, map[string]any{"accessKey": newSecret + "2"}))
	if err := svc.LogEvent(ctx, auditapp.AuditContext{TenantID: tenant.String(), ActorID: actor.String()}, ev); err != nil {
		t.Fatal(err)
	}
	if n := countRows(ctx, t, db, `SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = 'i-2' AND changes::text LIKE '%[changed]%'
		AND changes::text NOT LIKE '%`+newSecret+`%'`, tenant.String()); n != 1 {
		t.Error("the new row is not stored masked")
	}

	hd := handler.NewAuditHandler(svc, validator.New(), logger.NewNop())
	read := func(name, url string, fn http.HandlerFunc) string {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenant.String())
		c = context.WithValue(c, middleware.UserIDKey, actor.String())
		c = context.WithValue(c, middleware.IsAdminKey, true)
		rec := httptest.NewRecorder()
		fn(rec, req.WithContext(c))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	for name, body := range map[string]string{
		"list":       read("list", "/api/v1/audit-logs", hd.List),
		"CSV":        read("CSV", "/api/v1/audit-logs/export?format=csv", hd.Export),
		"JSON lines": read("JSON lines", "/api/v1/audit-logs/export?format=jsonl", hd.Export),
	} {
		if strings.Contains(body, oldSecret) || strings.Contains(body, newSecret) {
			t.Errorf("%s shows a secret", name)
		}
		// A hidden value is marked, so a reader does not take it for the value.
		if strings.Count(body, "[changed]") < 4 || !strings.Contains(body, "i-1") {
			t.Errorf("%s does not mark what it hides: %s", name, body)
		}
	}

	if r, h := stored(); r != row || h != hash {
		t.Error("reading changed the stored row or its hash")
	}
	res, err := svc.VerifyChain(ctx, tenant, 0)
	if err != nil || !res.OK || res.Verified < 2 {
		t.Fatalf("verify: ok=%v verified=%d breaks=%+v err=%v", res != nil && res.OK, verified(res), breaks(res), err)
	}
	if body := read("verify", "/api/v1/audit-logs/verify", hd.VerifyChain); !strings.Contains(body, `"ok":true`) {
		t.Errorf("the check says %s", body)
	}
}
