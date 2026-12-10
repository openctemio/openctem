package routes

// GET /api/v1/admin/keys over the real route registration: every console
// role reads it (read-only, no step-up); an organization admin's token, an
// API key, a sensor key and an anonymous caller are refused; no write verb is
// routed; the answer is the inventory and nothing else.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/keyinventory"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

func newKeysHarness(t *testing.T) *chainHarness {
	t.Helper()
	return newChainHarness(t, func(hs *Handlers, _ *postgres.DB, _ *adminconsole.Service) {
		svc := keyinventory.New(keyinventory.Config{Secrets: keyinventory.SecretFacts{EncryptionKey: true}}, keyinventory.Deps{})
		hs.AdminKeys = handler.NewAdminKeysHandler(svc.Build)
	})
}

func TestAdminKeysRoute(t *testing.T) {
	h := newKeysHarness(t)
	org := h.organization(0)

	refused := map[string]map[string]string{
		"anonymous":          {},
		"organization owner": {"Authorization": "Bearer " + h.tenantToken(org, "owner")},
		"organization admin": {"Authorization": "Bearer " + h.tenantToken(org, "admin")},
		// Console routes read only the console session cookie: a tenant API
		// key or a sensor key, in either header form, never authenticates.
		"api key (bearer)":    {"Authorization": "Bearer oct_" + strings.Repeat("a", 40)},
		"api key (header)":    {"X-API-Key": "oct_" + strings.Repeat("a", 40)},
		"sensor key (bearer)": {"Authorization": "Bearer octs_" + strings.Repeat("b", 40)},
		"sensor key (header)": {"X-Sensor-Key": "octs_" + strings.Repeat("b", 40)},
	}
	for name, hdr := range refused {
		code, body := h.send(http.MethodGet, "/api/v1/admin/keys", hdr)
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("%s: %d %s, want 401/403", name, code, body)
		}
		if strings.Contains(body, "encryption_key") {
			t.Fatalf("%s: inventory served to a refused caller: %s", name, body)
		}
	}

	for _, role := range []admin.AdminRole{admin.AdminRoleReadonly, admin.AdminRoleOpsAdmin, admin.AdminRoleSuperAdmin} {
		// One harness per role: the console's verify step is rate limited.
		c := newKeysHarness(t).newAdmin(role)
		c.verify()
		code, body := c.do(http.MethodGet, "/api/v1/admin/keys", nil, false)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", role, code, body)
		}
		var got keyinventory.Inventory
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Items) == 0 || got.Items[0].ID != "encryption_key" || !got.Items[0].NeverRotate {
			t.Fatalf("%s: inventory = %+v", role, got)
		}
		for _, verb := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			if code, _ := c.do(verb, "/api/v1/admin/keys", nil, false); code < 400 {
				t.Fatalf("%s: %s accepted: %d", role, verb, code)
			}
		}
	}
}
