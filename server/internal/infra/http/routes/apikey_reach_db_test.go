package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A key reads the assets of its owner's teams only. An administrator without
// a team therefore gets a key that reads nothing: the list and the question
// asked before a key is made say so with the number.
func TestAPIKeyReach_DB(t *testing.T) {
	h := newGRBHarness(t)
	log := logger.NewNop()
	db := &postgres.DB{DB: h.db}
	asset := func(tenant shared.ID, name string) shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
			id.String(), tenant.String(), name)
		return id
	}
	sees := func(user, tenant, asset shared.ID) {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			user.String(), tenant.String(), asset.String())
	}
	a1, a2, gone := asset(h.tenant, "reach-1.example.com"), asset(h.tenant, "reach-2.example.com"), asset(h.tenant, "reach-gone.example.com")
	for _, a := range []shared.ID{a1, a2, gone} {
		sees(h.member, h.tenant, a)
	}
	h.exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, gone.String())
	// Out of scope: the key's lists leave a retired asset out, not one that is
	// only never scanned (reach-2).
	retired := asset(h.tenant, "reach-retired.example.com")
	sees(h.member, h.tenant, retired)
	h.exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, retired.String())
	h.exec(`UPDATE assets SET out_of_scope_kind = 'do_not_scan', out_of_scope_since = now() WHERE id = $1`, a2.String())
	// The administrator reads something in another organization, nothing here.
	sees(h.admin, h.other, asset(h.other, "reach-foreign.example.com"))

	h.apiKey(h.tenant, h.admin, "admin-key", "active", 24*time.Hour)
	h.apiKey(h.tenant, h.member, "member-key", "active", 24*time.Hour)
	h.apiKey(h.tenant, h.member, "revoked-key", "revoked", 24*time.Hour)
	h.apiKey(h.tenant, h.member, "lapsed-key", "active", -time.Hour)

	svc := apikey.NewService(postgres.NewAPIKeyRepository(db), "test-pepper", log)
	svc.SetReachCounter(postgres.NewDataScopeRepository(db))
	hd := handler.NewAPIKeyHandler(svc, validator.New(), log)
	get := func(fn http.HandlerFunc, user shared.ID, admin bool, into any) int {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/api-keys?per_page=50", nil)
		ctx := context.WithValue(req.Context(), middleware.TenantIDKey, h.tenant.String())
		ctx = context.WithValue(ctx, middleware.IsAdminKey, admin)
		ctx = context.WithValue(ctx, middleware.UserIDKey, user.String())
		rec := httptest.NewRecorder()
		fn(rec, req.WithContext(ctx))
		_ = json.Unmarshal(rec.Body.Bytes(), into)
		return rec.Code
	}

	var list struct {
		Data []struct {
			Name          string `json:"name"`
			VisibleAssets *int   `json:"visible_assets"`
		} `json:"data"`
	}
	if code := get(hd.List, h.admin, true, &list); code != http.StatusOK || len(list.Data) != 4 {
		t.Fatalf("list = %d, %d keys", code, len(list.Data))
	}
	want := map[string]int{"admin-key": 0, "member-key": 2, "revoked-key": -1, "lapsed-key": -1}
	for _, k := range list.Data {
		got := -1
		if k.VisibleAssets != nil {
			got = *k.VisibleAssets
		}
		if got != want[k.Name] {
			t.Errorf("%s reads %d assets, want %d (-1 = not said)", k.Name, got, want[k.Name])
		}
	}

	// A member gets only their own keys, so never how much another person sees.
	list.Data = nil
	if code := get(hd.List, h.member, false, &list); code != http.StatusOK || len(list.Data) != 3 {
		t.Fatalf("a member's list = %d, %d keys, want their own 3", code, len(list.Data))
	}
	for _, k := range list.Data {
		if k.Name == "admin-key" {
			t.Error("a member got another person's key")
		}
	}
	list.Data = nil
	if code := get(hd.List, h.lead, false, &list); code != http.StatusOK || len(list.Data) != 0 {
		t.Errorf("a member without a key = %d, %d keys, want none", code, len(list.Data))
	}

	for user, n := range map[shared.ID]int{h.admin: 0, h.member: 2} {
		var one struct {
			VisibleAssets *int `json:"visible_assets"`
		}
		if code := get(hd.Reach, user, user == h.admin, &one); code != http.StatusOK || one.VisibleAssets == nil || *one.VisibleAssets != n {
			t.Errorf("a new key would read %v (%d), want %d", one.VisibleAssets, code, n)
		}
	}
}
