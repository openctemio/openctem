package routes

// Import-only API keys (issue #4899) against a migrated database: the key
// and its limits are stored and read back, its asset group must be the
// organization's, it is refused on every route but the upload routes, and
// the group filter never crosses tenants.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestImportOnlyAPIKey_DB(t *testing.T) {
	h := newKeyRESTHarness(t)
	ctx := context.Background()
	groups := postgres.NewAssetGroupRepository(&postgres.DB{DB: h.db})
	h.keys.SetImportGroupChecker(groups.GroupInTenant)

	tenantA, tenantB := h.tenant(`{}`), h.tenant(`{}`)
	account := h.member(tenantA, "admin") // stands in for a service account holding the import rights
	groupA, groupB := uuid.NewString(), uuid.NewString()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'ci')`, groupA, tenantA)
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'theirs')`, groupB, tenantB)
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(ctx, `DELETE FROM asset_group_members WHERE asset_group_id IN ($1, $2)`, groupA, groupB)
		_, _ = h.db.ExecContext(ctx, `DELETE FROM assets WHERE tenant_id IN ($1, $2)`, tenantA, tenantB)
		_, _ = h.db.ExecContext(ctx, `DELETE FROM asset_groups WHERE id IN ($1, $2)`, groupA, groupB)
	})

	in := func(group string) apikey.CreateInput {
		return apikey.CreateInput{
			TenantID: tenantA, UserID: account, Name: "ci-import-" + uuid.NewString()[:8], ExpiresInDays: 90,
			Access: "import", ImportAssetGroupID: group, ImportFormat: "ctis", ForServiceAccount: true, CallerIsAdmin: true,
		}
	}

	t.Run("a group of another organization is refused", func(t *testing.T) {
		if _, err := h.keys.Create(ctx, in(groupB)); !errors.Is(err, apikey.ErrImportKeyGroup) {
			t.Fatalf("err = %v, want ErrImportKeyGroup", err)
		}
	})

	res, err := h.keys.Create(ctx, in(groupA))
	if err != nil {
		t.Fatalf("mint import key: %v", err)
	}
	key := res.Plaintext

	t.Run("access and limits are stored and read back", func(t *testing.T) {
		repo := postgres.NewAPIKeyRepository(&postgres.DB{DB: h.db})
		got, err := repo.GetByID(ctx, res.Key.ID(), shared.MustIDFromString(tenantA))
		if err != nil {
			t.Fatal(err)
		}
		if !got.ImportOnly() || got.ImportAssetGroupID() == nil || got.ImportAssetGroupID().String() != groupA || got.ImportFormat() != "ctis" {
			t.Fatalf("read back access=%s group=%v format=%q", got.Access(), got.ImportAssetGroupID(), got.ImportFormat())
		}
		if got.ExpiresAt() == nil {
			t.Fatal("an import key must expire")
		}
		// Another tenant cannot read it.
		if _, err := repo.GetByID(ctx, res.Key.ID(), shared.MustIDFromString(tenantB)); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("cross-tenant read: err = %v", err)
		}
		// A read key reads back as read.
		plain, err := h.keys.Create(ctx, apikey.CreateInput{TenantID: tenantA, UserID: account, Name: "read-" + uuid.NewString()[:8],
			ExpiresInDays: 30, Scopes: []string{"assets:read"}})
		if err != nil {
			t.Fatal(err)
		}
		if g, _ := repo.GetByID(ctx, plain.Key.ID(), shared.MustIDFromString(tenantA)); g.Access() != apikeydom.AccessRead {
			t.Fatalf("read key access = %s", g.Access())
		}
	})

	t.Run("the database refuses limits on a read key", func(t *testing.T) {
		_, err := h.db.ExecContext(ctx, `UPDATE api_keys SET import_format = 'ctis' WHERE id = (
			SELECT id FROM api_keys WHERE tenant_id = $1 AND access = 'read' LIMIT 1)`, tenantA)
		if err == nil || !strings.Contains(err.Error(), "chk_api_keys_import_limits") {
			t.Fatalf("err = %v, want the import limits check", err)
		}
		if _, err := h.db.ExecContext(ctx, `UPDATE api_keys SET access = 'write' WHERE id = $1`, res.Key.ID().String()); err == nil {
			t.Fatal("unknown access accepted")
		}
	})

	t.Run("refused on every other route, reads included", func(t *testing.T) {
		bearer := map[string]string{"Authorization": "Bearer " + key}
		for _, rq := range []keyReq{
			{method: http.MethodGet, path: "/api/v1/key-probe"},
			{method: http.MethodPost, path: "/api/v1/key-probe"},
			{method: http.MethodGet, path: "/api/v1/key-probe/audit"},
			{method: http.MethodGet, path: "/api/v1/api-keys"},
			{method: http.MethodPost, path: "/api/v1/api-keys"},
		} {
			rq.headers = bearer
			if code, body := h.do(rq); code != http.StatusForbidden {
				t.Errorf("%s %s = %d %s, want 403", rq.method, rq.path, code, body)
			}
		}
	})

	t.Run("group filter stays in its tenant", func(t *testing.T) {
		inA, outA, inB := uuid.NewString(), uuid.NewString(), uuid.NewString()
		for _, a := range []struct{ id, tenant string }{{inA, tenantA}, {outA, tenantA}, {inB, tenantB}} {
			h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
				a.id, a.tenant, "imp-"+a.id[:8]+".example.com")
		}
		h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, groupA, inA)
		// A member row pointing at another tenant's asset must not count.
		h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, groupA, inB)
		ids := []shared.ID{shared.MustIDFromString(inA), shared.MustIDFromString(outA), shared.MustIDFromString(inB)}
		got, err := groups.FilterGroupAssetIDs(ctx, shared.MustIDFromString(tenantA), shared.MustIDFromString(groupA), ids)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].String() != inA {
			t.Fatalf("admitted %v, want only %s", got, inA)
		}
		// The group asked under another tenant matches nothing.
		got, err = groups.FilterGroupAssetIDs(ctx, shared.MustIDFromString(tenantB), shared.MustIDFromString(groupA), ids)
		if err != nil || len(got) != 0 {
			t.Fatalf("cross-tenant group: %v %v", got, err)
		}
		if ok, _ := groups.GroupInTenant(ctx, shared.MustIDFromString(tenantB), shared.MustIDFromString(groupA)); ok {
			t.Fatal("group reported in another tenant")
		}
	})
}
