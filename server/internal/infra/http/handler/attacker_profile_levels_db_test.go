package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// TestAttackerProfile_RefusesUnknownLevels: a network access or credential
// level outside the fixed set is refused on create and update (it would
// silently rank as the weakest level in threat generation), while a value an
// older profile already holds can be saved unchanged. Another tenant's
// profile answers 404.
func TestAttackerProfile_RefusesUnknownLevels(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	otherTenant := seedHandlerTenant(ctx, t, db)
	h := NewAttackerProfileHandler(postgres.NewAttackerProfileRepository(&postgres.DB{DB: db}), logger.NewNop())

	send := func(method, tenant, id, body string) *httptest.ResponseRecorder {
		t.Helper()
		base := cycleRequest(method, "/api/v1/attacker-profiles", tenant, id)
		req := httptest.NewRequestWithContext(base.Context(), method, "/api/v1/attacker-profiles", strings.NewReader(body))
		w := httptest.NewRecorder()
		if method == http.MethodPost {
			h.Create(w, req)
		} else {
			h.Update(w, req)
		}
		return w
	}

	if w := send(http.MethodPost, tenantID, "", `{"name":"a","profile_type":"custom","capabilities":{"network_access":"dmz"}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("create dmz = %d, want 400; %s", w.Code, w.Body.String())
	}
	if w := send(http.MethodPost, tenantID, "", `{"name":"a","profile_type":"custom","capabilities":{"credential_level":"root"}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("create root = %d, want 400", w.Code)
	}
	if w := send(http.MethodPost, tenantID, "", `{"name":"a","profile_type":"custom","capabilities":{"network_access":"internal","credential_level":"user"}}`); w.Code != http.StatusCreated {
		t.Fatalf("create internal = %d, want 201; %s", w.Code, w.Body.String())
	}

	older := mustID(ctx, t, db,
		`INSERT INTO attacker_profiles (tenant_id, name, profile_type, capabilities)
		 VALUES ($1,'older','custom','{"network_access":"dmz"}'::jsonb) RETURNING id`, tenantID)
	if w := send(http.MethodPut, tenantID, older, `{"name":"older renamed","profile_type":"custom","capabilities":{"network_access":"dmz"}}`); w.Code != http.StatusOK {
		t.Fatalf("update keeping dmz = %d, want 200; %s", w.Code, w.Body.String())
	}
	if w := send(http.MethodPut, tenantID, older, `{"name":"older","profile_type":"custom","capabilities":{"network_access":"dmz","credential_level":"root"}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("update adding root = %d, want 400", w.Code)
	}
	if w := send(http.MethodPut, otherTenant, older, `{"name":"x","profile_type":"custom","capabilities":{"network_access":"internal"}}`); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d, want 404", w.Code)
	}
	var name string
	if err := db.QueryRowContext(ctx, `SELECT name FROM attacker_profiles WHERE id=$1`, older).Scan(&name); err != nil || name != "older renamed" {
		t.Fatalf("stored name = %q, %v", name, err)
	}
}

// TestAttackerProfile_OtherTenantIsNotFound: once the statements moved into
// the repository, another tenant still gets 404 on get, update and delete of
// a profile, sees none of it in its list, and the row is unchanged.
func TestAttackerProfile_OtherTenantIsNotFound(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	owner := seedHandlerTenant(ctx, t, db)
	other := seedHandlerTenant(ctx, t, db)
	h := NewAttackerProfileHandler(postgres.NewAttackerProfileRepository(&postgres.DB{DB: db}), logger.NewNop())
	id := mustID(ctx, t, db,
		`INSERT INTO attacker_profiles (tenant_id, name, profile_type) VALUES ($1,'mine','custom') RETURNING id`, owner)

	call := func(handle http.HandlerFunc, method, tenant, body string) *httptest.ResponseRecorder {
		t.Helper()
		base := cycleRequest(method, "/api/v1/attacker-profiles/"+id, tenant, id)
		req := httptest.NewRequestWithContext(base.Context(), method, "/api/v1/attacker-profiles/"+id, strings.NewReader(body))
		w := httptest.NewRecorder()
		handle(w, req)
		return w
	}

	if w := call(h.Get, http.MethodGet, other, ""); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get = %d, want 404", w.Code)
	}
	if w := call(h.Update, http.MethodPut, other, `{"name":"x","profile_type":"custom"}`); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d, want 404", w.Code)
	}
	if w := call(h.Delete, http.MethodDelete, other, ""); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d, want 404", w.Code)
	}
	if w := call(h.List, http.MethodGet, other, ""); w.Code != http.StatusOK || strings.Contains(w.Body.String(), id) {
		t.Fatalf("cross-tenant list = %d, leaks the profile: %s", w.Code, w.Body.String())
	}
	if w := call(h.Get, http.MethodGet, owner, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"mine"`) {
		t.Fatalf("owner get = %d; %s", w.Code, w.Body.String())
	}

	// A malformed id is a 404, not a database error.
	bad := cycleRequest(http.MethodGet, "/api/v1/attacker-profiles/nope", owner, "nope")
	w := httptest.NewRecorder()
	h.Get(w, bad)
	if w.Code != http.StatusNotFound {
		t.Fatalf("malformed id = %d, want 404", w.Code)
	}
}
