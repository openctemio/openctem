package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The owner confirmation answers on the real schema, through the routes with
// the data scope guard: a listed owner answers; an administrator who may edit
// assets answers for an owner; a member who sees the asset but is not an owner
// and cannot edit gets 403; a member who cannot see it gets 404; another
// organization's caller gets 404 and changes nothing; "not mine" leaves the
// owners as they are and tells the owners and administrators by asset name;
// the bulk answer takes at most 200 and counts what it skipped; an asset with
// nothing to confirm is 409.
func TestOwnerConfirmation_Answers(t *testing.T) {
	h := newDSHarness(t)
	tenant := h.tenant.String()
	a := h.assetA.String()
	readOnly := []string{"assets:read"}
	// memberA (in scope of asset A) is a listed owner of it. assetA is public
	// and high, so it is eligible once it has an owner of its tenant.
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, a, h.memberA.String())
	count := func(q string, args ...any) int {
		var n int
		if err := h.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	state := func(asset string) string {
		var s string
		_ = h.db.QueryRowContext(context.Background(), `SELECT state FROM asset_owner_confirmations WHERE tenant_id = $1 AND asset_id = $2`, tenant, asset).Scan(&s)
		return s
	}
	path := "/api/v1/assets/" + a + "/owner-confirmation"
	ownersBefore := count(`SELECT count(*) FROM asset_owners WHERE asset_id = $1`, a)

	// A bad answer is refused before anything is stored.
	if st, body := h.doWithPerms(h.memberA, readOnly, http.MethodPost, path, map[string]any{"answer": "maybe"}); st != http.StatusBadRequest {
		t.Errorf("bad answer = %d (%.200s)", st, body)
	}
	if st, _ := h.doWithPerms(h.memberA, readOnly, http.MethodPost, path, map[string]any{"answer": "mine", "note": strings.Repeat("x", 501)}); st != http.StatusBadRequest {
		t.Errorf("note over 500 characters = %d", st)
	}

	// A member who sees the asset but is neither an owner nor allowed to edit: 403.
	if st, body := h.doWithPerms(h.memberFull, readOnly, http.MethodPost, path, map[string]any{"answer": "mine"}); st != http.StatusForbidden {
		t.Errorf("non-owner reader = %d (%.200s), want 403", st, body)
	}
	// A member who cannot see the asset: 404, never 403.
	if st, body := h.doWithPerms(h.memberStrict, readOnly, http.MethodPost, path, map[string]any{"answer": "mine"}); st != http.StatusNotFound {
		t.Errorf("out of scope = %d (%.200s), want 404", st, body)
	}
	if state(a) != "" {
		t.Fatalf("a refused answer stored state %q", state(a))
	}

	// The listed owner answers "mine"; the answer is audited with no note text.
	if st, body := h.doWithPerms(h.memberA, readOnly, http.MethodPost, path, map[string]any{"answer": "mine", "note": "still mine, secret-note"}); st != http.StatusNoContent {
		t.Fatalf("owner mine = %d (%.200s)", st, body)
	}
	if state(a) != "confirmed" {
		t.Errorf("state %q, want confirmed", state(a))
	}
	var meta string
	if err := h.db.QueryRowContext(context.Background(), `SELECT COALESCE(metadata::text, '') FROM audit_logs WHERE tenant_id = $1 AND action = 'asset.owner_confirmed' AND resource_id = $2 AND actor_id = $3`,
		tenant, a, h.memberA.String()).Scan(&meta); err != nil {
		t.Fatalf("no audit entry: %v", err)
	}
	if !strings.Contains(meta, `"note": "yes"`) || strings.Contains(meta, "secret-note") {
		t.Errorf("audit metadata %s: want note present yes and no note text", meta)
	}

	// An administrator (assets:write) answers for the owner.
	if st, body := h.do(h.owner, true, http.MethodPost, path, map[string]any{"answer": "mine"}); st != http.StatusNoContent {
		t.Errorf("admin mine = %d (%.200s)", st, body)
	}

	// Another organization's caller names this asset: 404, nothing changes.
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "ds-oc-other-"+other)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	if st, body := h.doAsTenant(other, h.owner, true, http.MethodPost, path, map[string]any{"answer": "not_mine"}); st != http.StatusNotFound {
		t.Errorf("tenant B on tenant A's asset = %d (%.200s), want 404", st, body)
	}
	if state(a) != "confirmed" {
		t.Errorf("tenant B changed the state to %q", state(a))
	}

	// "Not mine": the owners stay, the asset is disputed, and the other people
	// who care are told by asset name, never the one who answered.
	if st, body := h.doWithPerms(h.memberA, readOnly, http.MethodPost, path, map[string]any{"answer": "not_mine", "note": "moved teams"}); st != http.StatusNoContent {
		t.Fatalf("owner not_mine = %d (%.200s)", st, body)
	}
	if state(a) != "disputed" {
		t.Errorf("state %q, want disputed", state(a))
	}
	if count(`SELECT count(*) FROM asset_owners WHERE asset_id = $1`, a) != ownersBefore ||
		count(`SELECT count(*) FROM asset_owners WHERE asset_id = $1 AND user_id = $2`, a, h.memberA.String()) != 1 {
		t.Errorf("not_mine changed the owners")
	}
	var title, body string
	if err := h.db.QueryRowContext(context.Background(), `SELECT title, body FROM notifications WHERE tenant_id = $1 AND notification_type = 'owner_confirmation' AND audience_id = $2`,
		tenant, h.owner.String()).Scan(&title, &body); err != nil {
		t.Fatalf("the administrator got no notice: %v", err)
	}
	if !strings.Contains(body, "not theirs") || !strings.Contains(body, dsMarkerAssetA) || strings.Contains(body, "moved teams") {
		t.Errorf("notice %q / %q: want the asset name and no note text", title, body)
	}
	if n := count(`SELECT count(*) FROM notifications WHERE tenant_id = $1 AND notification_type = 'owner_confirmation' AND audience_id = $2`, tenant, h.memberA.String()); n != 0 {
		t.Errorf("the person who answered was notified %d times", n)
	}

	// The list filter and the Needs attention reason read the stored question.
	for _, v := range []string{"disputed", "open"} {
		if ids := h.listIDs(h.owner, true, "attribution=approved&owner_confirmation="+v); len(ids) != 1 || ids[0] != a {
			t.Errorf("owner_confirmation=%s lists %v, want only the disputed asset", v, ids)
		}
	}
	if ids := h.listIDs(h.owner, true, "attribution=approved&owner_confirmation=due"); len(ids) != 0 {
		t.Errorf("owner_confirmation=due lists %v, want none", ids)
	}
	if _, sum := h.attention(h.owner, true); sum.OwnerNotConfirmed.Count != 1 {
		t.Errorf("owner_not_confirmed = %d, want 1", sum.OwnerNotConfirmed.Count)
	}

	// An asset with no owner has nothing to confirm: 409 with its own code.
	b := h.assetB.String()
	st, rb := h.do(h.owner, true, http.MethodPost, "/api/v1/assets/"+b+"/owner-confirmation", map[string]any{"answer": "mine"})
	if st != http.StatusConflict || !strings.Contains(rb, "OWNER_NOTHING_TO_CONFIRM") {
		t.Errorf("nothing to confirm = %d (%.200s), want 409 OWNER_NOTHING_TO_CONFIRM", st, rb)
	}
	if state(b) != "" {
		t.Errorf("a refused answer stored state %q", state(b))
	}

	// Bulk: the cap is 200; the rest of the answers are counted.
	ids := make([]string, 201)
	for i := range ids {
		ids[i] = shared.NewID().String()
	}
	if st, rb := h.do(h.owner, true, http.MethodPost, "/api/v1/assets/owner-confirmation/bulk", map[string]any{"asset_ids": ids, "answer": "mine"}); st != http.StatusBadRequest {
		t.Errorf("201 assets = %d (%.200s), want 400", st, rb)
	}
	st, rb = h.do(h.owner, true, http.MethodPost, "/api/v1/assets/owner-confirmation/bulk",
		map[string]any{"asset_ids": []string{a, b, "not-an-id", shared.NewID().String()}, "answer": "mine"})
	var res struct{ Answered, Skipped int }
	_ = json.Unmarshal([]byte(rb), &res)
	if st != http.StatusOK || res.Answered != 1 || res.Skipped != 3 {
		t.Errorf("bulk = %d %s, want 1 answered and 3 skipped", st, rb)
	}
	if state(a) != "confirmed" {
		t.Errorf("bulk mine left state %q", state(a))
	}
	// A reader who owns nothing skips everything and changes nothing.
	st, rb = h.doWithPerms(h.memberFull, readOnly, http.MethodPost, "/api/v1/assets/owner-confirmation/bulk", map[string]any{"asset_ids": []string{a}, "answer": "not_mine"})
	res.Answered, res.Skipped = 0, 0
	_ = json.Unmarshal([]byte(rb), &res)
	if st != http.StatusOK || res.Answered != 0 || res.Skipped != 1 || state(a) != "confirmed" {
		t.Errorf("non-owner bulk = %d %s state %q", st, rb, state(a))
	}
}

// doAsTenant sends a request as user, with the caller's organization set to
// tenant (a caller of another organization).
func (h *dsHarness) doAsTenant(tenant string, user shared.ID, admin bool, method, path string, body any) (int, string) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(context.Background(), method, h.srv.URL+path, bytes.NewReader(b))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", user.String())
	req.Header.Set("X-Test-Tenant", tenant)
	if admin {
		req.Header.Set("X-Test-Admin", "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}
