package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
)

// scanNotices records the notices the scan approval service sends.
type scanNotices struct {
	mu  sync.Mutex
	got []notification.NotificationParams
}

func (n *scanNotices) Notify(_ context.Context, p notification.NotificationParams) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.got = append(n.got, p)
	return nil
}

// take returns who was told what (message code -> people) and forgets it.
func (n *scanNotices) take() map[string][]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[string][]string{}
	for _, p := range n.got {
		if p.Message != nil && p.AudienceID != nil {
			out[p.Message.Code] = append(out[p.Message.Code], p.AudienceID.String())
		}
	}
	n.got = nil
	return out
}

func wantTold(t *testing.T, what string, got []string, want ...policyUser) {
	t.Helper()
	ids := make([]string, 0, len(want))
	for _, u := range want {
		ids = append(ids, u.id)
	}
	slices.Sort(ids)
	got = slices.Clone(got)
	slices.Sort(got)
	if !slices.Equal(got, ids) {
		t.Errorf("%s: told %v, want %v", what, got, ids)
	}
}

const hiddenApprovalText = "This scan has targets you cannot see. Somebody with full access has to approve it."

// approver is a member whose role approves scans and who sees assets.
func (w *scanWorld) approver(assets ...string) policyUser {
	w.t.Helper()
	u := w.authzPolicyHarness.member(w.org, "member")
	w.grantCustomRole(&u, w.org, "scans:read", "scans:approve", "assets:read")
	for _, a := range assets {
		w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, u.id, w.org, a)
	}
	return u
}

// submit asks for approval of scan id as u and returns the request.
func (w *scanWorld) submit(u policyUser, id string) string {
	w.t.Helper()
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(w.send(u, http.MethodPost, "/api/v1/scans/"+id+"/approval", `{"justification":"x"}`)), &out); err != nil || out.ID == "" {
		w.t.Fatalf("submit: %v", err)
	}
	return out.ID
}

type approvalView struct {
	Status        string `json:"status"`
	CanApprove    bool   `json:"can_approve"`
	Blocked       string `json:"approve_blocked"`
	EligibleCount int    `json:"eligible_approver_count"`
}

func (w *scanWorld) approval(u policyUser, id string) approvalView {
	w.t.Helper()
	var out approvalView
	if err := json.Unmarshal([]byte(w.expect(u, http.MethodGet, "/api/v1/scan-approvals/"+id, "", http.StatusOK)), &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// Nobody approves a scan with targets they cannot see, however the scan names
// them. They may reject it. The notice goes to those who can approve.
func TestScanApprovals_ApproverSeesEveryTarget_DB(t *testing.T) {
	w := newScanWorld(t)
	w.governance()
	limited, full := w.approver(w.visible), w.approver(w.visible, w.hidden)
	set := func(q string, args ...any) func(string) {
		return func(id string) { w.exec(q, append([]any{id}, args...)...) }
	}
	cases := map[string]struct {
		targets []string
		more    func(id string)
	}{
		"a named target":      {targets: []string{scanVisible, scanHidden}},
		"an asset group":      {targets: []string{scanVisible}, more: set(`UPDATE scans SET asset_group_ids = ARRAY[$2::uuid] WHERE id = $1`, w.hiddenGroup)},
		"the old group field": {targets: []string{scanVisible}, more: set(`UPDATE scans SET asset_group_id = $2 WHERE id = $1`, w.hiddenGroup)},
		"a rule": {targets: []string{scanVisible}, more: set(`UPDATE scans SET asset_selection = $2::jsonb WHERE id = $1`,
			`{"v":1,"filter":{"field":"name","op":"in","value":["`+scanHidden+`"]}}`)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			id := w.intrusiveScan(w.owner, c.targets...)
			if c.more != nil {
				c.more(id)
			}
			w.notes.take()
			req := w.submit(w.admin, id)
			wantTold(t, "request", w.notes.take()["scan_approval.awaiting_your_approval"], w.owner, full)

			if v := w.approval(limited, req); v.CanApprove || v.Blocked != "targets_hidden" || v.EligibleCount != 2 {
				t.Errorf("the limited approver is shown %+v", v)
			}
			if v := w.approval(full, req); !v.CanApprove || v.Blocked != "" || v.EligibleCount != 2 {
				t.Errorf("the approver with access is shown %+v", v)
			}
			got := w.expect(limited, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusForbidden)
			if !strings.Contains(got, hiddenApprovalText) || strings.Contains(got, scanHidden) {
				t.Errorf("refusal: %s", got)
			}
			if v := w.approval(w.owner, req); v.Status != "pending" {
				t.Errorf("status %s after the refusal", v.Status)
			}
			w.expect(w.viewer, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusForbidden)
			w.expect(w.otherOwner, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusNotFound)
			w.expect(full, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusOK)
		})
	}

	// The limited approver may still reject.
	req := w.submit(w.admin, w.intrusiveScan(w.owner, scanVisible, scanHidden))
	w.expect(limited, http.MethodPost, "/api/v1/scan-approvals/"+req+"/reject", `{"note":"no"}`, http.StatusOK)

	// What they see completely they approve as before.
	req = w.submit(w.admin, w.intrusiveScan(w.owner, scanVisible))
	if v := w.approval(limited, req); !v.CanApprove || v.Blocked != "" || v.EligibleCount != 3 {
		t.Errorf("a scan in sight: %+v", v)
	}
	w.expect(limited, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusOK)

	// The access at the moment of approval counts, not the one at the request.
	req = w.submit(w.admin, w.intrusiveScan(w.owner, scanVisible, scanHidden))
	w.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, full.id, w.hidden)
	w.expect(full, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusForbidden)
	w.expect(w.owner, http.MethodPost, "/api/v1/scan-approvals/"+req+"/approve", `{}`, http.StatusOK)
}

// When the rule names only people who cannot see every target, the owners are
// told that nobody can approve.
func TestScanApprovals_OwnersToldWhenNobodyCanApprove_DB(t *testing.T) {
	w := newScanWorld(t)
	limited := w.approver(w.visible)
	w.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}', $2::jsonb) WHERE id = $1`, w.org,
		`{"mode":"on","rules":[{"id":"6b1f5d1e-6a8e-4f53-9d5a-1f3e1b2c3d4e","name":"Intrusive scans","enabled":true,"conditions":{"min_intensity":"intrusive"},"requirement":{"approvals":1,"approver_user_ids":["`+limited.id+`"]}}]}`)

	req := w.submit(w.admin, w.intrusiveScan(w.admin, scanVisible, scanHidden))
	told := w.notes.take()
	wantTold(t, "approvers", told["scan_approval.awaiting_your_approval"])
	wantTold(t, "owners", told["scan_approval.no_approver"], w.owner)
	w.expect(w.admin, http.MethodPost, "/api/v1/scan-approvals/"+req+"/remind", "", http.StatusOK)
	wantTold(t, "owners, reminded", w.notes.take()["scan_approval.no_approver"], w.owner)

	w.submit(w.admin, w.intrusiveScan(w.admin, scanVisible))
	told = w.notes.take()
	wantTold(t, "a scan in sight", told["scan_approval.awaiting_your_approval"], limited)
	wantTold(t, "owners", told["scan_approval.no_approver"])
}
