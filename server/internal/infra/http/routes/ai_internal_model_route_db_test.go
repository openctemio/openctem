package routes

// The platform's model marked as internal, through the real routers and tables
// (docs/specs/ai-internal-platform-model.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/app/platformai"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

const internalModelAddress = "http://10.0.0.5:11434/v1"

// Scenarios 1, 2, 6, 9 to 13: every organization decides for itself, for one
// mark, and never reads the platform's address.
func TestAIInternalModel_OrganizationsChoose_DB(t *testing.T) {
	ctx := context.Background()
	const (
		path    = "/api/v1/organization/settings/ai/masking"
		real    = path + "/real-data"
		secrets = real + "/secrets"
	)
	var (
		console *platformai.Service
		masking *tenantai.MaskingService
	)
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		repo := postgres.NewTenantAISettingsRepository(db)
		audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		// The test's own store, so that no other test's platform settings are touched.
		console = platformai.NewService(cst.NewRepo(), cst.Cipher(t), consolesetting.NewRecorder(nil, nil, "", nil), false, "", "", nil)
		hs.AISettings = handler.NewAISettingsHandler(tenantai.NewService(repo, crypto.NewNoOpEncryptor(), audit, nil, nil, log), validator.New(), log)
		masking = tenantai.NewMaskingService(repo, nil, nil, nil, nil, audit, log)
		masking.SetConnections(tenantai.WithInternalModel(repo, console, log), repo)
		hs.AIMasking = handler.NewAIMaskingHandler(masking, validator.New(), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)

	super := cst.SuperAdmin(t)
	server := platformai.Input{Enabled: true, Provider: llm.ProviderOpenAICompatible, Model: "llama3", BaseURL: internalModelAddress, AllowPrivate: true, Reason: "own server"}
	version := 0
	update := func(in platformai.Input) {
		t.Helper()
		got, err := console.Update(ctx, super, in, version, "", "")
		if err != nil {
			t.Fatal(err)
		}
		version = got.Version
	}
	mark := func() {
		t.Helper()
		got, err := console.MarkInternal(ctx, super, platformai.InternalInput{RunBy: "Example IT", PassesNothingOn: true, Reason: "in our network"}, version, "", "")
		if err != nil {
			t.Fatal(err)
		}
		version = got.Version
	}
	update(server)

	org, other := h.tenant(), h.tenant()
	for _, id := range []string{org, other} {
		h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, enabled_at, enabled_by) VALUES ($1, 'platform', now(), 'admin')`, id)
	}
	orgAdmin, otherAdmin := h.member(org, "admin"), h.member(other, "admin")
	writer := h.member(org, "member")
	h.grantCustomRole(&writer, org, "settings:read", "settings:write")
	repo := postgres.NewTenantAISettingsRepository(&postgres.DB{DB: h.db})
	may := func(id string) tenant.AIRealData {
		t.Helper()
		tid := shared.MustIDFromString(id)
		set, err := tenantai.WithInternalModel(repo, console, logger.NewNop()).Get(ctx, tid, tenant.AISettings{})
		if err != nil {
			t.Fatal(err)
		}
		got, err := masking.RealData(ctx, tid, set.Connection())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	connection := func(u policyUser) handler.AIMaskingConnection {
		t.Helper()
		body := h.expect(u, http.MethodGet, path, "", http.StatusOK)
		if strings.Contains(body, "10.0.0.") {
			t.Errorf("an organization reads the platform's address: %s", body)
		}
		var got handler.AIMaskingResponse
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		return got.Connection
	}
	confirm := func(mark string) string {
		t.Helper()
		return `{"mark":"` + mark + `","version":"` + connection(orgAdmin).Version + `","under_our_control":true}`
	}

	// Not marked: not offered, and asking for it is refused.
	if c := connection(orgAdmin); c.MayHaveRealData || c.Mark != "" {
		t.Errorf("not marked: %+v", c)
	}
	h.expect(orgAdmin, http.MethodPost, real, confirm(uuid.NewString()), http.StatusBadRequest)

	// Marked: everybody stays masked until they choose.
	mark()
	first := connection(orgAdmin)
	if !first.MayHaveRealData || first.RunBy != "Example IT" || first.Mark == "" || first.RealData || first.EndedAt != nil {
		t.Fatalf("marked: %+v", first)
	}
	if may(org).Allowed || may(other).Allowed {
		t.Fatal("the mark alone let real data go")
	}
	h.expect(writer, http.MethodPost, real, confirm(first.Mark), http.StatusForbidden)
	h.expect(orgAdmin, http.MethodPost, real, `{"mark":"`+first.Mark+`","version":"`+first.Version+`"}`, http.StatusBadRequest)
	h.expect(orgAdmin, http.MethodPost, real, `{"mark":"`+first.Mark+`","under_our_control":true}`, http.StatusConflict)
	h.expect(orgAdmin, http.MethodPost, real, confirm(uuid.NewString()), http.StatusConflict)
	h.expect(orgAdmin, http.MethodPost, secrets, confirm(first.Mark), http.StatusConflict)
	if may(org).Allowed {
		t.Fatal("a refused choice was stored")
	}

	h.expect(orgAdmin, http.MethodPost, real, confirm(first.Mark), http.StatusOK)
	if got := may(org); !got.Allowed || got.Secrets || may(other).Allowed {
		t.Fatalf("one organization chose: %+v, the other %+v", got, may(other))
	}
	h.expect(orgAdmin, http.MethodPost, secrets, confirm(first.Mark), http.StatusOK)
	if got := may(org); !got.Secrets {
		t.Fatalf("secrets: %+v", got)
	}
	h.expect(orgAdmin, http.MethodDelete, secrets, "", http.StatusOK)
	if got := may(org); !got.Allowed || got.Secrets {
		t.Fatalf("secrets off: %+v", got)
	}

	// Another model ends it: behind one address a gateway can send each model
	// somewhere else. So does another address, for good.
	server.Model = "llama4"
	update(server)
	if may(org).Allowed {
		t.Fatal("the choice counts for another model")
	}
	h.expect(orgAdmin, http.MethodPost, real, confirm(first.Mark), http.StatusBadRequest)
	mark()
	if may(org).Allowed {
		t.Fatal("the mark of the other model brought the choice back")
	}
	h.expect(orgAdmin, http.MethodPost, real, confirm(connection(orgAdmin).Mark), http.StatusOK)
	if !may(org).Allowed {
		t.Fatal("chosen for the other model, but not allowed")
	}
	moved := server
	moved.BaseURL = "http://10.0.0.6:11434/v1"
	update(moved)
	if may(org).Allowed {
		t.Fatal("the choice counts for another address")
	}
	if c := connection(orgAdmin); c.RealData || c.MayHaveRealData || c.EndedAt == nil {
		t.Errorf("after the address changed: %+v, want off with the date it ended", c)
	}
	if c := connection(otherAdmin); c.EndedAt != nil {
		t.Errorf("an organization that never chose is told: %+v", c)
	}
	h.expect(orgAdmin, http.MethodPost, real, confirm(first.Mark), http.StatusBadRequest)
	update(server)
	mark()
	if may(org).Allowed {
		t.Fatal("the old address, marked again, brought the choice back")
	}
	again := connection(orgAdmin)
	if again.Mark == first.Mark || again.EndedAt == nil {
		t.Errorf("marked again: %+v", again)
	}
	h.expect(orgAdmin, http.MethodPost, real, confirm(first.Mark), http.StatusConflict)
	h.expect(orgAdmin, http.MethodPost, real, confirm(again.Mark), http.StatusOK)
	if c := connection(orgAdmin); !c.RealData || c.EndedAt != nil {
		t.Errorf("chosen again: %+v", c)
	}

	// Its own provider and back: the choice has ended.
	settings := "/api/v1/organization/settings/ai"
	h.expect(orgAdmin, http.MethodPut, settings,
		`{"source":"own","provider":"openai_compatible","base_url":"https://1.1.1.1/v1","model":"local"}`, http.StatusOK)
	h.expect(orgAdmin, http.MethodPut, settings, `{"source":"platform"}`, http.StatusOK)
	if may(org).Allowed {
		t.Error("switching to its own provider and back kept the choice")
	}

	// Nothing the organization can read holds the address.
	var leaks int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1
		AND (metadata::text || COALESCE(message, '')) LIKE '%10.0.0.%'`, org).Scan(&leaks); err != nil {
		t.Fatal(err)
	}
	allowed := h.auditRows(org, "ai_settings.real_data_allowed")
	if leaks != 0 || len(allowed) != 3 || allowed[0].severity != "critical" {
		t.Errorf("audit: %d rows with the address, %d allowed", leaks, len(allowed))
	}
}

// Scenarios 3 to 5 on the console's routes: who may mark, and with what.
func TestAIInternalModel_ConsoleRoutes_DB(t *testing.T) {
	h := platformSettingsHarness(t, false)
	const ai, path = "/api/v1/admin/settings/ai", "/api/v1/admin/settings/ai/internal"
	h.exec(`INSERT INTO platform_settings (key, value, version, source, updated_at) VALUES ('ai.platform',
		'{"enabled":true,"provider":"openai_compatible","model":"m","base_url":"http://10.0.0.5:11434/v1","allow_private":true}', 1, 'console', now())`)
	body := map[string]any{"run_by": "Example IT", "passes_nothing_on": true, "reason": "in our network", "version": 1}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	reader.autoStepUp = true
	if code, _ := reader.do(http.MethodPut, path, body, true); code != http.StatusForbidden {
		t.Errorf("a read-only administrator marked the model: %d", code)
	}
	super := h.newAdmin(admin.AdminRoleSuperAdmin)
	super.verify()
	super.closeStepUpWindow()
	if code, _ := super.do(http.MethodPut, path, body, true); code != http.StatusUnauthorized {
		t.Fatalf("without a fresh confirmation: %d", code)
	}
	super.autoStepUp = true
	for _, missing := range []string{"run_by", "passes_nothing_on", "reason"} {
		in := map[string]any{}
		for k, v := range body {
			if k != missing {
				in[k] = v
			}
		}
		if code, _ := super.do(http.MethodPut, path, in, true); code != http.StatusBadRequest {
			t.Errorf("without %s: %d", missing, code)
		}
	}
	code, resp := super.do(http.MethodPut, path, body, true)
	if code != http.StatusOK || !strings.Contains(resp, `"run_by":"Example IT"`) || !strings.Contains(resp, super.a.Email()) {
		t.Fatalf("mark: %d %s", code, resp)
	}
	code, resp = super.do(http.MethodGet, ai, nil, false)
	if code != http.StatusOK || !strings.Contains(resp, `"internal":{`) || !jsonHasBool(resp, "may_be_internal", true) {
		t.Fatalf("read back: %d %s", code, resp)
	}
	if code, _ := super.do(http.MethodPut, path, body, true); code != http.StatusConflict {
		t.Errorf("a stale version: %d", code)
	}
	code, resp = super.do(http.MethodDelete, path, map[string]any{"reason": "moved", "version": 2}, true)
	if code != http.StatusOK || strings.Contains(resp, `"internal":{`) {
		t.Fatalf("remove: %d %s", code, resp)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_audit_logs WHERE admin_id = $1 AND severity = 'critical'
		AND action IN ($2, $3)`, super.a.ID().String(), platformai.ActionInternalMarked, platformai.ActionInternalRemoved).Scan(&n); err != nil || n != 2 {
		t.Errorf("critical audit rows %d %v, want 2", n, err)
	}
}
