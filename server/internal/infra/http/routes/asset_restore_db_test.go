package routes

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Restoring deleted assets: who may, what others get, one audit entry each.
// Requires DATABASE_URL.
func TestAssetRestore_WhoMayUndoADelete(t *testing.T) {
	h := newDSHarness(t)
	const path = "/api/v1/assets/bulk/reactivate"
	seed := func(name string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, id, h.tenant.String(), name)
		return id
	}
	mine, theirs := seed("restore-mine.example.com"), seed("restore-theirs.example.com")
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, mine, h.memberA.String())
	h.exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'contains')`,
		h.tenant.String(), mine, h.assetA.String())
	if status, body := h.do(h.memberA, false, http.MethodDelete, "/api/v1/assets/"+mine, nil); status != http.StatusNoContent {
		t.Fatalf("member delete = %d %s", status, body)
	}
	if status, body := h.do(h.owner, true, http.MethodDelete, "/api/v1/assets/"+theirs, nil); status != http.StatusNoContent {
		t.Fatalf("owner delete = %d %s", status, body)
	}
	ask := func(ids ...string) map[string]any { return map[string]any{"asset_ids": ids} }

	if status, _ := h.doWithPerms(h.memberA, []string{"assets:read", "assets:write"}, http.MethodPost, path, ask(mine)); status != http.StatusForbidden {
		t.Errorf("without assets:delete = %d, want 403", status)
	}
	// A restricted member: their own delete comes back, another person's is
	// answered like an id that does not exist.
	unknown := shared.NewID().String()
	status, body := h.do(h.memberA, false, http.MethodPost, path, ask(mine, theirs, unknown))
	if status != http.StatusOK || !strings.Contains(body, `"restored":[{"id":"`+mine+`","name":"restore-mine.example.com","left_out":0}]`) ||
		strings.Count(body, `"reason":"not_found"`) != 2 || strings.Contains(body, "restore-theirs") {
		t.Fatalf("member restore = %d %s", status, body)
	}
	if status, _ := h.do(h.memberA, false, http.MethodGet, "/api/v1/assets/"+mine, nil); status != http.StatusOK {
		t.Errorf("the member reads the restored asset = %d, want 200 (owned again)", status)
	}
	var links int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM asset_relationships WHERE source_asset_id = $1`, mine).Scan(&links); err != nil || links != 1 {
		t.Errorf("%d relationships after restore (%v), want 1", links, err)
	}
	// An administrator restores anybody's; a second time there is nothing to do.
	if status, body := h.do(h.owner, true, http.MethodPost, path, ask(theirs)); status != http.StatusOK || !strings.Contains(body, "restore-theirs.example.com") {
		t.Errorf("owner restore = %d %s", status, body)
	}
	if _, body := h.do(h.owner, true, http.MethodPost, path, ask(theirs)); !strings.Contains(body, "not_found") {
		t.Errorf("second restore = %s", body)
	}
	// A name in use again is said as such.
	if status, _ := h.do(h.owner, true, http.MethodDelete, "/api/v1/assets/"+theirs, nil); status != http.StatusNoContent {
		t.Fatal("delete again")
	}
	seed("restore-theirs.example.com")
	if _, body := h.do(h.owner, true, http.MethodPost, path, ask(theirs)); !strings.Contains(body, `"reason":"name_in_use"`) {
		t.Errorf("restore over a taken name = %s", body)
	}
	if rows := h.auditRows("asset.restored"); len(rows) != 2 {
		t.Errorf("%d audit entries, want 2", len(rows))
	}
}
