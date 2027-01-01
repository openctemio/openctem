package routes

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The switch that lets details of findings leave to connected applications:
// off for everybody, turned on and off by administrators of the organization,
// audited, and untouched when the rest of the policy is saved.
func TestFindingDetailsSwitch_Routes_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		svc := tenant.NewTenantService(postgres.NewTenantRepository(db), log,
			tenant.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		hs.MCPSettings = handler.NewMCPSettingsHandler(svc, nil, log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	const settings, path = "/api/v1/mcp-access/settings", "/api/v1/mcp-access/settings/finding-details"
	org, foreign := h.tenant(), h.tenant()
	admin, foreignAdmin := h.member(org, "admin"), h.member(foreign, "admin")
	writer := h.member(org, "member")
	h.grantCustomRole(&writer, org, "settings:read", "settings:write")
	has := func(when, body string, want bool) {
		t.Helper()
		if got := strings.Contains(body, `"finding_details":true`); got != want {
			t.Errorf("%s: %v, want %v in %s", when, got, want, body)
		}
	}
	get := func() string { t.Helper(); return h.expect(admin, http.MethodGet, settings, "", http.StatusOK) }

	has("never set", get(), false)
	h.expect(writer, http.MethodPost, path, "", http.StatusForbidden)
	has("after a refusal", get(), false)
	on := h.expect(admin, http.MethodPost, path, "", http.StatusOK)
	has("on", on, true)
	if !strings.Contains(on, admin.id) || !strings.Contains(on, "finding_details_since") {
		t.Errorf("who and when: %s", on)
	}
	has("another organization", h.expect(foreignAdmin, http.MethodGet, settings, "", http.StatusOK), false)
	h.expect(admin, http.MethodPost, path, "", http.StatusOK)
	has("saving the policy", h.expect(admin, http.MethodPut, settings, `{"enabled":true,"any_client":true,"finding_details":false}`, http.StatusOK), true)
	h.expect(writer, http.MethodDelete, path, "", http.StatusForbidden)
	has("off", h.expect(admin, http.MethodDelete, path, "", http.StatusOK), false)
	has("saving the policy while off", h.expect(admin, http.MethodPut, settings, `{"enabled":true,"finding_details":true}`, http.StatusOK), false)

	// Turning on what is on is no change: one entry each.
	switched, off := h.auditRows(org, "mcp_settings.details_on"), h.auditRows(org, "mcp_settings.details_off")
	if len(switched) != 1 || len(off) != 1 || switched[0].severity != "critical" || switched[0].actor != admin.id {
		t.Errorf("audit rows: %+v %+v", switched, off)
	}
}

// Three pages write one section of the settings: the policy, the details
// switch and when AI has to ask. Whatever the order, each changes its own part
// only. The date of the switch is part of that: a new date would end the right
// of every connection.
func TestMCPSettings_EachPageChangesItsOwnPart_DB(t *testing.T) {
	h := newChangeAuditHarness(t)
	svc := tenant.NewTenantService(postgres.NewTenantRepository(&postgres.DB{DB: h.db}), logger.NewNop())
	ctx, by := t.Context(), auditapp.AuditContext{ActorID: "an administrator"}
	var org string
	var want tenantdom.MCPSettings
	step := 0
	writers := map[string]func() error{
		// As from a page that knows nothing of the other two.
		"policy": func() error {
			want.RefreshDays = 5 + step
			_, err := svc.UpdateMCPSettings(ctx, org, tenantdom.MCPSettings{RefreshDays: want.RefreshDays}, by)
			return err
		},
		"details": func() error {
			got, err := svc.UpdateMCPFindingDetails(ctx, org, want.FindingDetails == nil, by)
			if err != nil {
				return err
			}
			if (got.FindingDetails == nil) != (want.FindingDetails != nil) {
				t.Errorf("the switch did not turn: %+v", got.FindingDetails)
			}
			want.FindingDetails = got.FindingDetails
			return nil
		},
		"asking": func() error {
			want.ActsMode, want.Acts = "ask_all", map[string]string{"comment": []string{"run", "ask"}[step%2]}
			want.ActsLimits = map[string]int{"outside": step}
			_, err := svc.UpdateAIActs(ctx, org, want.ActsMode, want.Acts, want.ActsLimits, by)
			return err
		},
	}
	for _, order := range [][]string{
		{"policy", "details", "asking"}, {"policy", "asking", "details"}, {"details", "policy", "asking"},
		{"details", "asking", "policy"}, {"asking", "policy", "details"}, {"asking", "details", "policy"},
	} {
		org, want = h.tenant(), tenantdom.MCPSettings{}
		// Three rounds: the switch goes on, off and on again.
		for round := range 3 {
			for _, w := range order {
				step++
				if err := writers[w](); err != nil {
					t.Fatalf("%v, round %d, %s: %v", order, round, w, err)
				}
				got, err := svc.GetMCPSettings(ctx, org)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(*got, want) {
					t.Errorf("%v, round %d, after %s:\n got %+v (details %+v)\nwant %+v (details %+v)", order, round, w, *got, got.FindingDetails, want, want.FindingDetails)
				}
			}
		}
	}
}
