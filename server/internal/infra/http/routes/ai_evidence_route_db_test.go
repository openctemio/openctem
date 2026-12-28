package routes

// Settings > AI > Data masking, what scanners recorded, through the real
// router and table (docs/specs/ai-evidence.md).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func TestAIEvidenceRoutes_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		repo := postgres.NewTenantAISettingsRepository(db)
		audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		hs.AISettings = handler.NewAISettingsHandler(tenantai.NewService(repo, crypto.NewNoOpEncryptor(), audit, nil, nil, log), validator.New(), log)
		masking := tenantai.NewMaskingService(repo, nil, nil, nil, nil, audit, log)
		masking.SetConnections(repo, repo)
		masking.SetEvidence(aievidence.NewService(postgres.NewFindingEvidenceRepository(db), repo), repo)
		hs.AIMasking = handler.NewAIMaskingHandler(masking, validator.New(), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)

	const (
		settings = "/api/v1/organization/settings/ai"
		path     = settings + "/masking"
		evidence = path + "/evidence"
		url      = "https://1.1.1.1/v1" // a literal, so that no name is resolved
		other    = "https://8.8.8.8/v1"
	)
	org, foreign := h.tenant(), h.tenant()
	for _, id := range []string{org, foreign} {
		h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by)
			VALUES ($1, 'own', 'openai_compatible', $2, 'local', now(), 'admin')`, id, url)
		h.t.Cleanup(func() {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenant_ai_settings WHERE tenant_id = $1`, id)
		})
	}
	admin, foreignAdmin := h.member(org, "admin"), h.member(foreign, "admin")
	writer := h.member(org, "member")
	h.grantCustomRole(&writer, org, "settings:read", "settings:write")
	has := func(when, body string, want bool) {
		t.Helper()
		if got := strings.Contains(body, `"evidence":true`); got != want {
			t.Errorf("%s: evidence = %v, want %v in %s", when, got, want, body)
		}
	}
	get := func() string { t.Helper(); return h.expect(admin, http.MethodGet, path, "", http.StatusOK) }
	confirm := func(address string) string {
		t.Helper()
		return `{"connection":"own","provider":"openai_compatible","base_url":"` + address + `","version":"` + shownVersion(t, get()) + `"}`
	}

	has("never set", get(), false)
	if !strings.Contains(get(), `"may_have_evidence":true`) {
		t.Fatalf("not offered: %s", get())
	}
	h.expect(writer, http.MethodPost, evidence, confirm(url), http.StatusForbidden)
	h.expect(admin, http.MethodPost, evidence, confirm(other), http.StatusConflict)
	h.expect(admin, http.MethodPost, evidence, `{"connection":"worker"}`, http.StatusBadRequest)
	h.expect(admin, http.MethodPost, evidence, `{"connection":"own","provider":"openai_compatible","base_url":"`+url+`"}`, http.StatusConflict)
	has("after refusals", get(), false)

	has("on", h.expect(admin, http.MethodPost, evidence, confirm(url), http.StatusOK), true)
	has("another organization", h.expect(foreignAdmin, http.MethodGet, path, "", http.StatusOK), false)
	// The masked classes and real data are separate settings.
	h.expect(admin, http.MethodPut, path, `{"off":["ips"],"mask_subdomain_labels":false,"terms":[]}`, http.StatusOK)
	h.expect(admin, http.MethodPost, path+"/real-data", `{"provider":"openai_compatible","base_url":"`+url+`","version":"`+shownVersion(t, get())+`","under_our_control":true}`, http.StatusOK)
	h.expect(admin, http.MethodDelete, path+"/real-data", "", http.StatusOK)
	has("after other edits", get(), true)
	h.expect(writer, http.MethodDelete, evidence, "", http.StatusForbidden)
	has("off", h.expect(admin, http.MethodDelete, evidence, "", http.StatusOK), false)

	allowed, stopped := h.auditRows(org, "ai_settings.evidence_allowed"), h.auditRows(org, "ai_settings.evidence_stopped")
	if len(allowed) != 1 || len(stopped) != 1 || allowed[0].severity != "critical" || allowed[0].actor != admin.id {
		t.Errorf("audit rows: %+v %+v", allowed, stopped)
	}

	// Another address ends it, and the old address does not bring it back.
	h.expect(admin, http.MethodPost, evidence, confirm(url), http.StatusOK)
	h.expect(admin, http.MethodPut, settings, `{"base_url":"`+other+`"}`, http.StatusOK)
	has("address changed", get(), false)
	h.expect(admin, http.MethodPut, settings, `{"base_url":"`+url+`"}`, http.StatusOK)
	has("address changed back", get(), false)
	// So does another model, or another sign-in: behind one address of a gateway
	// they can lead to another receiver.
	for name, change := range map[string]string{"model": `{"model":"local-2"}`, "sign-in": `{"sign_in":"bearer"}`} {
		h.expect(admin, http.MethodPost, evidence, confirm(url), http.StatusOK)
		h.expect(admin, http.MethodPut, settings, change, http.StatusOK)
		has(name+" changed", get(), false)
	}
	// What the page showed before a change allows nothing after it.
	shown := confirm(url)
	h.expect(admin, http.MethodPut, settings, `{"sign_in":"none"}`, http.StatusOK)
	h.expect(admin, http.MethodPost, evidence, shown, http.StatusConflict)
	has("an old page", get(), false)
}
