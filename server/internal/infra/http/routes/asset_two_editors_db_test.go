package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The answer to an edit made on an old value names the current one
// (docs/specs/asset-two-editors.md). It is told only about an asset the caller
// may see: another organization's, or one outside the data scope, is not found.
func TestAssetTwoEditors_IsolationAndScope(t *testing.T) {
	h := newDSHarness(t)
	other, foreign := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "ds-two-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality) VALUES ($1, $2, 'other-two.example.com', 'domain', 'low')`,
		foreign.String(), other.String())
	const current = "what another person wrote"
	for _, id := range []shared.ID{foreign, h.assetA, h.assetB} {
		h.exec(`UPDATE assets SET description = $1 WHERE id = $2`, current, id.String())
	}
	edit := map[string]any{"description": "mine", "expected": map[string]string{"description": "an old value"}}
	put := func(user shared.ID, admin bool, id shared.ID) (int, string) {
		t.Helper()
		return h.do(user, admin, http.MethodPut, "/api/v1/assets/"+id.String(), edit)
	}

	// The same edit of an asset the caller sees is refused with the value, so
	// the 404s below are not an accident of the request.
	if status, body := put(h.memberA, false, h.assetA); status != http.StatusConflict || !strings.Contains(body, current) {
		t.Fatalf("own asset: %d %.300s, want 409 with the current value", status, body)
	}
	for _, c := range []struct {
		name  string
		user  shared.ID
		admin bool
		id    shared.ID
	}{
		{"another organization", h.owner, true, foreign},
		{"outside the data scope", h.memberA, false, h.assetB},
	} {
		status, body := put(c.user, c.admin, c.id)
		if status != http.StatusNotFound || strings.Contains(body, current) || strings.Contains(body, "ASSET_CHANGED") {
			t.Errorf("%s: %d %.300s, want 404 without the current value", c.name, status, body)
		}
		var stored string
		if err := h.db.QueryRowContext(t.Context(), `SELECT description FROM assets WHERE id = $1`, c.id.String()).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != current {
			t.Errorf("%s: stored %q, the asset was changed", c.name, stored)
		}
	}
}
