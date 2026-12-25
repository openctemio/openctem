package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ assetapp.HiddenKeeper = (*postgres.ScopeEffectsRepository)(nil)

// "Stays hidden" for assets seen again: only for the caller's own assets in
// that state, with assets:write, and with one audit entry.
// Requires DATABASE_URL.
func TestAssetKeepHidden(t *testing.T) {
	h := newDSHarness(t)
	ctx := context.Background()
	repo := postgres.NewScopeEffectsRepository(&postgres.DB{DB: h.db})
	for _, id := range []shared.ID{h.assetA, h.assetB} {
		if _, err := h.db.ExecContext(ctx, `UPDATE assets SET status = 'archived', out_of_scope_kind = 'archived_seen', out_of_scope_since = now() - interval '9 days',
			hidden_since = now() - interval '9 days', last_seen = now() WHERE id = $1`, id.String()); err != nil {
			t.Fatal(err)
		}
	}
	kept := func(id shared.ID) (k bool) {
		t.Helper()
		if err := h.db.QueryRowContext(ctx, `SELECT hidden_kept_at IS NOT NULL FROM assets WHERE id = $1`, id.String()).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	const path = "/api/v1/assets/bulk/keep-hidden"
	both := map[string]any{"asset_ids": []string{h.assetA.String(), h.assetB.String()}}

	if status, _ := h.doWithPerms(h.memberA, []string{"assets:read"}, http.MethodPost, path, both); status != http.StatusForbidden {
		t.Errorf("without assets:write = %d, want 403", status)
	}
	if status, _ := h.do(h.owner, true, http.MethodPost, path, map[string]any{"asset_ids": []string{}}); status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		t.Errorf("no assets = %d, want a refusal", status)
	}
	if kept(h.assetA) || kept(h.assetB) {
		t.Fatal("a refused call wrote")
	}
	// Another organization's call changes nothing here.
	if ids, err := repo.KeepHidden(ctx, shared.NewID(), []shared.ID{h.assetA, h.assetB}); err != nil || len(ids) != 0 {
		t.Errorf("another organization kept %v (%v)", ids, err)
	}
	status, body := h.do(h.memberA, false, http.MethodPost, path, both)
	if status != http.StatusOK || !strings.Contains(body, `"updated":1`) || !strings.Contains(body, `"failed":1`) {
		t.Fatalf("member = %d %.200s, want one kept and one failed", status, body)
	}
	if !kept(h.assetA) || kept(h.assetB) {
		t.Errorf("kept A=%v B=%v, want only the asset in the member's scope", kept(h.assetA), kept(h.assetB))
	}
	rows := h.auditRows("asset.kept_hidden")
	if len(rows) != 1 || !strings.Contains(rows[0].Metadata, h.assetA.String()) || strings.Contains(rows[0].Metadata, h.assetB.String()) {
		t.Errorf("audit %+v, want one entry naming only the kept asset", rows)
	}
}
