package routes

// Settings > AI > Data masking, real data for one connection, through the
// real router and table (docs/specs/ai-masking-per-connection.md).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func newRealDataRouteHarness(t *testing.T) *authzPolicyHarness {
	t.Helper()
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		repo := postgres.NewTenantAISettingsRepository(db)
		audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		hs.AISettings = handler.NewAISettingsHandler(tenantai.NewService(repo, crypto.NewNoOpEncryptor(), audit, nil, nil, log), validator.New(), log)
		masking := tenantai.NewMaskingService(repo, nil, nil, nil, nil, audit, log)
		masking.SetConnections(repo, repo)
		hs.AIMasking = handler.NewAIMaskingHandler(masking, validator.New(), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	return newChangeAuditHarness(t)
}

func TestAIRealDataRoutes_DB(t *testing.T) {
	const (
		path    = "/api/v1/organization/settings/ai/masking"
		real    = path + "/real-data"
		secrets = real + "/secrets"
		url     = "https://1.1.1.1/v1" // a literal, so that no name is resolved
		other   = "https://8.8.8.8/v1"
	)
	h := newRealDataRouteHarness(t)
	org, foreign := h.tenant(), h.tenant()
	for _, id := range []string{org, foreign} {
		h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by)
			VALUES ($1, 'own', 'openai_compatible', $2, 'local', now(), 'admin')`, id, url)
		h.t.Cleanup(func() {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, id)
		})
	}
	admin, foreignAdmin := h.member(org, "admin"), h.member(foreign, "admin")
	writer := h.member(org, "member") // settings:write, but not an administrator
	h.grantCustomRole(&writer, org, "settings:read", "settings:write")
	confirm := func(address string) string {
		return `{"provider":"openai_compatible","base_url":"` + address + `","under_our_control":true}`
	}
	has := func(when, body string, allowed, secret bool) {
		t.Helper()
		for field, want := range map[string]bool{"real_data": allowed, "real_secrets": secret} {
			if got := strings.Contains(body, `"`+field+`":true`); got != want {
				t.Errorf("%s: %s = %v, want %v in %s", when, field, got, want, body)
			}
		}
	}
	get := func() string { t.Helper(); return h.expect(admin, http.MethodGet, path, "", http.StatusOK) }

	has("never set", get(), false, false)
	if !strings.Contains(get(), `"may_have_real_data":true`) || !strings.Contains(get(), url) {
		t.Fatalf("the connection is not shown: %s", get())
	}

	// Refusals store nothing.
	h.expect(writer, http.MethodPost, real, confirm(url), http.StatusForbidden)
	h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusConflict)
	h.expect(admin, http.MethodPost, real, confirm(other), http.StatusConflict)
	h.expect(admin, http.MethodPost, real, `{"provider":"openai_compatible","base_url":"`+url+`"}`, http.StatusBadRequest)
	has("after refusals", get(), false, false)

	has("allowed", h.expect(admin, http.MethodPost, real, confirm(url), http.StatusOK), true, false)
	has("secrets", h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusOK), true, true)
	// The other organization has the same address and gets nothing from it.
	has("another organization", h.expect(foreignAdmin, http.MethodGet, path, "", http.StatusOK), false, false)
	// Editing the classes keeps both.
	h.expect(admin, http.MethodPut, path, `{"off":["ips"],"mask_subdomain_labels":false,"terms":[]}`, http.StatusOK)
	has("after a policy edit", get(), true, true)
	// Turning off: one at a time, then all.
	has("secrets off", h.expect(admin, http.MethodDelete, secrets, "", http.StatusOK), true, false)
	h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusOK)
	h.expect(writer, http.MethodDelete, real, "", http.StatusForbidden)
	has("off", h.expect(admin, http.MethodDelete, real, "", http.StatusOK), false, false)

	allowed, stopped := h.auditRows(org, "ai_settings.real_data_allowed"), h.auditRows(org, "ai_settings.real_data_stopped")
	secretRows := h.auditRows(org, "ai_settings.real_secrets_allowed")
	if len(allowed) != 1 || len(secretRows) != 2 || len(stopped) != 2 {
		t.Fatalf("audit rows: allowed %d, secrets %d, stopped %d", len(allowed), len(secretRows), len(stopped))
	}
	if allowed[0].severity != "critical" || secretRows[0].severity != "critical" || allowed[0].actor != admin.id {
		t.Fatalf("audit rows: %+v %+v", allowed[0], secretRows[0])
	}

	// Another address ends both, and the old address does not bring them back.
	settings := "/api/v1/organization/settings/ai"
	move := func(set string) { t.Helper(); h.expect(admin, http.MethodPut, settings, set, http.StatusOK) }
	allowBoth := func() {
		t.Helper()
		h.expect(admin, http.MethodPost, real, confirm(url), http.StatusOK)
		has("both on", h.expect(admin, http.MethodPost, secrets, confirm(url), http.StatusOK), true, true)
	}
	for name, steps := range map[string][2]string{
		"address":  {`{"base_url":"` + other + `"}`, `{"base_url":"` + url + `"}`},
		"source":   {`{"source":"platform"}`, `{"source":"own"}`},
		"provider": {`{"provider":"claude","api_key":"sk-` + strings.ReplaceAll(uuid.NewString(), "-", "") + `"}`, `{"provider":"openai_compatible","base_url":"` + url + `"}`},
	} {
		allowBoth()
		h.exec(`UPDATE tenant_ai_settings SET model = 'local' WHERE tenant_id = $1`, org)
		move(steps[0])
		has(name+" changed", get(), false, false)
		move(steps[1])
		has(name+" changed back", get(), false, false)
	}
	var ended int
	if err := h.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'ai_settings.updated'
		AND metadata->>'real_data_ended' = 'true'`, org).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	if ended != 3 {
		t.Errorf("%d changes say that they ended the permission, want 3", ended)
	}
	// The model name and the key do not end it.
	allowBoth()
	move(`{"model":"local-2"}`)
	has("model renamed", get(), true, true)
}
