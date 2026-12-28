package routes

// Whose turn it is on a finding (docs/specs/reviewer-and-fixer.md R8, R9, R12):
// computed, on every row and on the finding, and a filter that selects the
// same findings.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var allTurns = []string{"check", "fix", "approver", "platform"}

// turnsOf lists every finding the caller sees and returns the turn each row
// says, "" where a row says none at all.
func (h *gsHarness) turnsOf(t *testing.T, c flCaller) map[string]string {
	t.Helper()
	status, _, body := h.listFindings(t, c, "out_of_scope=include&per_page=100")
	if status != http.StatusOK {
		t.Fatalf("%s GET /findings = %d: %.300s", c.name, status, body)
	}
	var out struct {
		Data []struct {
			ID   string `json:"id"`
			Turn string `json:"turn"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	got := map[string]string{}
	for _, d := range out.Data {
		got[d.ID] = d.Turn
	}
	return got
}

// wantTurn checks the row, the finding and the filter for one finding.
func (h *gsHarness) wantTurn(t *testing.T, what string, id shared.ID, want string) {
	t.Helper()
	owner := flCaller{"owner", h.owner, true}
	if got := h.turnsOf(t, owner)[id.String()]; got != want {
		t.Errorf("%s: the row says %q, want %q", what, got, want)
	}
	status, _, body := h.listFindingsPath(t, owner, "/api/v1/findings/"+id.String())
	var one struct {
		Turn string `json:"turn"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &one) != nil || one.Turn != want {
		t.Errorf("%s: the finding says %d %q, want %q", what, status, one.Turn, want)
	}
	for _, turn := range allTurns {
		ids, _, _ := h.listIDs(t, owner, "out_of_scope=include&per_page=100&turn="+turn)
		if slices.Contains(ids, id.String()) != (turn == want) {
			t.Errorf("%s: turn=%s lists it: %v, want %v", what, turn, turn != want, turn == want)
		}
	}
}

func (h *gsHarness) askStatus(tenant string, id shared.ID) {
	h.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, justification, status)
		VALUES ($1, $2, $3, 'false_positive', 'turn', 'pending')`, shared.NewID().String(), tenant, id.String())
}

func (h *gsHarness) startRetest(id shared.ID, deadline string) {
	h.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at)
		VALUES ($1, $2, $3, 'manual', 'fix_applied', 'x', 'https://a.example.com', now() + $4::interval)`,
		shared.NewID().String(), h.tenant.String(), id.String(), deadline)
}

func TestFindingTurn_FollowsTheFinding(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	f := h.addFindingOnA("new", "turn")
	set := func(status string) { h.exec(`UPDATE findings SET status = $2 WHERE id = $1`, f.String(), status) }

	h.wantTurn(t, "new", f, "check")
	set("in_review")
	h.wantTurn(t, "in review", f, "check")
	set("confirmed")
	h.wantTurn(t, "confirmed", f, "fix")
	set("in_progress")
	h.wantTurn(t, "in progress", f, "fix")

	h.askStatus(tid, f)
	h.wantTurn(t, "a false positive is asked for", f, "approver")
	h.exec(`UPDATE finding_status_approvals SET status = 'rejected' WHERE finding_id = $1`, f.String())
	h.wantTurn(t, "refused", f, "fix")

	set("fix_applied")
	h.wantTurn(t, "fix reported", f, "check")
	h.startRetest(f, "1 hour")
	h.wantTurn(t, "retest running", f, "platform")
	h.askStatus(tid, f)
	h.wantTurn(t, "asked for while the retest runs", f, "approver")
	h.exec(`DELETE FROM finding_status_approvals WHERE finding_id = $1`, f.String())
	h.exec(`UPDATE finding_retests SET deadline_at = now() - interval '1 minute' WHERE finding_id = $1`, f.String())
	h.wantTurn(t, "the retest passed its time", f, "check")

	for _, closed := range []string{"resolved", "false_positive", "accepted", "draft"} {
		set(closed)
		h.wantTurn(t, closed, f, "none")
	}
	h.exec(`UPDATE findings SET status = 'duplicate', duplicate_of = $2 WHERE id = $1`, f.String(), h.addFindingOnA("new", "turn-kept").String())
	h.wantTurn(t, "duplicate", f, "none")
	h.exec(`UPDATE findings SET status = 'confirmed', duplicate_of = NULL WHERE id = $1`, f.String())

	// The platform's scope pass copies the asset's state to its findings.
	pass := func() {
		if _, _, err := postgres.NewScopeEffectsRepository(&postgres.DB{DB: h.db}).SyncFlagCopies(context.Background(), h.tenant, 100, 10); err != nil {
			t.Fatal(err)
		}
	}
	h.exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, h.assetA.String())
	pass()
	h.wantTurn(t, "asset out of scope", f, "none")
	h.exec(`UPDATE assets SET out_of_scope_kind = 'do_not_scan' WHERE id = $1`, h.assetA.String())
	pass()
	h.wantTurn(t, "asset only not scanned", f, "fix")
	h.exec(`UPDATE assets SET out_of_scope_kind = NULL, out_of_scope_since = NULL WHERE id = $1`, h.assetA.String())
	pass()
	h.wantTurn(t, "back in scope", f, "fix")
}

// A retest or a request of another finding, and a retest on a finding whose
// fix nobody reported, change nothing.
func TestFindingTurn_WhatDoesNotTurn(t *testing.T) {
	h := newGroupScopeHarness(t)
	f, other := h.addFindingOnA("confirmed", "turn-a"), h.addFindingOnA("confirmed", "turn-b")
	h.startRetest(f, "1 hour")
	h.askStatus(h.tenant.String(), other)
	h.wantTurn(t, "a retest before the fix", f, "fix")
	h.exec(`UPDATE findings SET severity = 'low', kept_open_evidence_at = now(), verification_state = 'held' WHERE id = $1`, f.String())
	h.exec(`INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, $4, 'x')`,
		shared.NewID().String(), h.tenant.String(), f.String(), h.owner.String())
	h.wantTurn(t, "kept open, held, commented", f, "fix")
}

// Several values are any of them; the filter narrows inside what the caller
// sees and never reaches another organization.
func TestFindingTurn_FilterStaysInScope(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.exec(`UPDATE findings SET status = 'confirmed' WHERE id IN ($1, $2)`, h.findingA.String(), h.findingB.String())
	waiting := h.addFindingOnA("fix_applied", "turn-w")
	h.startRetest(waiting, "1 hour")
	h.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, h.findingB2.String())

	other, otherAsset, foreign := shared.NewID(), shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "turn-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'turn-other.example', 'domain')`, otherAsset.String(), other.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'sast', 'turn', 'turn', 'low', $1::text, 'confirmed')`, foreign.String(), other.String(), otherAsset.String())
	// A request of the other organization that names this one's finding.
	h.askStatus(other.String(), h.findingB)

	owner, memberA := flCaller{"owner", h.owner, true}, flCaller{"memberA", h.memberA, false}
	for _, tc := range []struct {
		c     flCaller
		query string
		want  []string
	}{
		{owner, "turn=fix&source_not=pentest", []string{h.findingA.String(), h.findingB.String()}},
		{memberA, "turn=fix", []string{h.findingA.String()}},
		{memberA, "turn=fix,platform", []string{h.findingA.String(), waiting.String()}},
		{memberA, "turn=approver", nil},
		{owner, "turn=approver", nil},
	} {
		got, total, _ := h.listIDs(t, tc.c, tc.query)
		if want := sorted(tc.want...); !slices.Equal(got, want) || int(total) != len(want) {
			t.Errorf("%s %s = %v (total %d), want %v", tc.c.name, tc.query, got, total, want)
		}
	}
	if status, _, body := h.listFindings(t, owner, "turn=nobody"); status != http.StatusBadRequest || !strings.Contains(body, "turn") {
		t.Errorf("an unknown turn = %d %.200s, want 400 naming it", status, body)
	}
}

// The default list is the same with and without the turn: nothing is hidden
// or reordered by it (R12).
func TestFindingTurn_DefaultListUnchanged(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.addFindingOnA("resolved", "turn-closed")
	owner := flCaller{"owner", h.owner, true}
	all, total, _ := h.listIDs(t, owner, "")
	var sum int
	for _, turn := range allTurns {
		ids, _, _ := h.listIDs(t, owner, "turn="+turn)
		sum += len(ids)
	}
	if int(total) != len(all) || sum != len(all)-1 {
		t.Errorf("default list %d of %d, turns together %d, want all but the closed one", len(all), total, sum)
	}
}
