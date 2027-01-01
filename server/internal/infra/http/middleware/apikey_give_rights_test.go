package middleware

import (
	"net/http"
	"testing"

	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A service account may hold a role with the right to give out rights
// (team:roles:assign, team:groups:members) when whoever gave it holds it. No
// key of it can use that right: a read key only reads, an import key only
// sends imports, whatever scopes the stored key carries.
func TestOrJWT_NoKindOfKeyGivesOutRights(t *testing.T) {
	rights := []string{"team:roles:read", "team:roles:write", "team:roles:assign", "team:groups:write", "team:groups:members",
		"service_accounts:manage", "integrations:api_keys:write"}
	read, _, _ := userKey(rights...)
	imports, _, _ := userKey(append(apikeydom.ImportScopes(), rights...)...)
	imports.SetImportAccess(nil, "")

	id, other := shared.NewID().String(), shared.NewID().String()
	for name, key := range map[string]*apikeydom.APIKey{"read": read, "import": imports} {
		h := newRESTHarness(&fakeAuthenticator{key: key})
		for _, c := range []struct{ method, path string }{
			{http.MethodPost, "/api/v1/users/" + id + "/roles"},
			{http.MethodPut, "/api/v1/users/" + id + "/roles"},
			{http.MethodDelete, "/api/v1/users/" + id + "/roles/" + other},
			{http.MethodPost, "/api/v1/roles"},
			{http.MethodPut, "/api/v1/roles/" + id},
			{http.MethodPost, "/api/v1/roles/" + id + "/members/bulk"},
			{http.MethodPost, "/api/v1/groups/" + id + "/members"},
			{http.MethodPost, "/api/v1/groups/" + id + "/roles"},
			{http.MethodPut, "/api/v1/groups/" + id + "/access"},
			{http.MethodPost, "/api/v1/service-accounts"},
			{http.MethodPost, "/api/v1/service-accounts/" + id + "/api-keys"},
		} {
			if code := h.serve(c.method, c.path, map[string]string{"Authorization": "Bearer oct_x"}); code != http.StatusForbidden {
				t.Errorf("%s key, %s %s = %d, want 403", name, c.method, c.path, code)
			}
		}
	}
}
