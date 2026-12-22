package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Business units were deleted under assets:write, which every member holds,
// and the member list returned every member's email to every member. Owner
// decision 2026-10-02: both are owner/admin only. Members keep creating and
// editing business units, and keep a name-only member list for the assignee
// and owner pickers.

func TestAuthzPolicy_BusinessUnitDeleteIsAdminOnly_DB(t *testing.T) {
	h := newAuthzPolicyHarness(t)
	tid := h.tenant()
	owner, admin, member, viewer := h.member(tid, "owner"), h.member(tid, "admin"), h.member(tid, "member"), h.member(tid, "viewer")

	newBU := func(name string) string {
		t.Helper()
		// A member still creates business units (assets:write).
		body := h.expect(member, http.MethodPost, "/api/v1/business-units", `{"name":"`+name+`"}`, http.StatusCreated)
		var bu struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(body), &bu); err != nil || bu.ID == "" {
			t.Fatalf("create business unit: %v %s", err, body)
		}
		return bu.ID
	}

	id := newBU("bu-delete-gate")
	h.expect(member, http.MethodPut, "/api/v1/business-units/"+id, `{"name":"bu-delete-gate-renamed"}`, http.StatusOK)
	h.expect(member, http.MethodDelete, "/api/v1/business-units/"+id, "", http.StatusForbidden)
	h.expect(viewer, http.MethodDelete, "/api/v1/business-units/"+id, "", http.StatusForbidden)
	h.expect(member, http.MethodGet, "/api/v1/business-units/"+id, "", http.StatusOK) // still there

	h.expect(admin, http.MethodDelete, "/api/v1/business-units/"+id, "", http.StatusNoContent)
	h.expect(owner, http.MethodDelete, "/api/v1/business-units/"+newBU("bu-owner-delete"), "", http.StatusNoContent)

	// Another tenant's admin cannot reach this tenant's unit.
	other := h.member(h.tenant(), "admin")
	id = newBU("bu-cross-tenant")
	if code, _ := h.do(other, http.MethodDelete, "/api/v1/business-units/"+id, ""); code == http.StatusNoContent {
		t.Fatal("an admin of another tenant deleted this tenant's business unit")
	}
	h.expect(member, http.MethodGet, "/api/v1/business-units/"+id, "", http.StatusOK)
}

// A business unit's criticality and assets set the effective criticality of
// those assets, and so the priority of their findings. A member edits names
// and owners; changing criticality, placement or assets needs the priority
// rules permission (owner and admin), lowering criticality needs a reason,
// and every change is audited with the values before and after.
func TestAuthzPolicy_BusinessUnitContextChange_DB(t *testing.T) {
	h := newAuthzPolicyHarness(t)
	tid := h.tenant()
	admin, member := h.member(tid, "admin"), h.member(tid, "member")

	body := h.expect(member, http.MethodPost, "/api/v1/business-units", `{"name":"bu-ctx","criticality":"critical"}`, http.StatusCreated)
	var bu struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &bu); err != nil || bu.ID == "" {
		t.Fatalf("create business unit: %v %s", err, body)
	}
	p := "/api/v1/business-units/" + bu.ID

	// Same criticality: a plain edit.
	h.expect(member, http.MethodPut, p, `{"name":"bu-ctx-renamed","criticality":"critical"}`, http.StatusOK)
	// A member cannot lower (or change) it, nor change the assets.
	h.expect(member, http.MethodPut, p, `{"name":"bu-ctx","criticality":"low","reason":"x"}`, http.StatusForbidden)
	h.expect(member, http.MethodPost, p+"/assets", `{"asset_id":"`+shared.NewID().String()+`"}`, http.StatusForbidden)
	h.expect(member, http.MethodDelete, p+"/assets/"+shared.NewID().String(), "", http.StatusForbidden)
	// An admin lowers it only with a reason.
	h.expect(admin, http.MethodPut, p, `{"name":"bu-ctx","criticality":"low"}`, http.StatusBadRequest)
	var crit string
	_ = h.db.QueryRowContext(context.Background(), `SELECT criticality FROM business_units WHERE id = $1`, bu.ID).Scan(&crit)
	if crit != "critical" {
		t.Fatalf("refused changes applied: criticality %q", crit)
	}
	h.expect(admin, http.MethodPut, p, `{"name":"bu-ctx","criticality":"low","reason":"unit retired"}`, http.StatusOK)

	var sev, meta, changes string
	if err := h.db.QueryRowContext(context.Background(), `SELECT severity, metadata::text, changes::text FROM audit_logs
		WHERE tenant_id = $1 AND resource_id = $2 AND action = 'business_unit.updated'
		ORDER BY logged_at DESC LIMIT 1`, tid, bu.ID).Scan(&sev, &meta, &changes); err != nil {
		t.Fatalf("no audit entry for the lowered criticality: %v", err)
	}
	if sev != "high" || !strings.Contains(meta, "unit retired") || !strings.Contains(changes, "critical") || !strings.Contains(changes, "low") {
		t.Errorf("audit entry: severity %q metadata %s changes %s", sev, meta, changes)
	}
	var created int
	_ = h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND action = 'business_unit.created'`, tid, bu.ID).Scan(&created)
	if created != 1 {
		t.Errorf("business_unit.created entries = %d, want 1", created)
	}
}

type memberRow struct {
	UserID      string  `json:"user_id"`
	Name        string  `json:"name"`
	Email       *string `json:"email"`
	LastLoginAt *string `json:"last_login_at"`
}

func (h *authzPolicyHarness) listMembers(u policyUser, tenantID, query string) []memberRow {
	h.t.Helper()
	body := h.expect(u, http.MethodGet, "/api/v1/tenants/"+tenantID+"/members?include=user,roles"+query, "", http.StatusOK)
	var resp struct {
		Data []memberRow `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		h.t.Fatalf("decode member list: %v %s", err, body)
	}
	return resp.Data
}

func TestAuthzPolicy_MemberEmailsAreAdminOnly_DB(t *testing.T) {
	h := newAuthzPolicyHarness(t)
	tid := h.tenant()
	owner, admin, member, viewer := h.member(tid, "owner"), h.member(tid, "admin"), h.member(tid, "member"), h.member(tid, "viewer")
	h.exec(`UPDATE users SET last_login_at = now() WHERE id = $1`, owner.id)
	all := []policyUser{owner, admin, member, viewer}

	// Members and viewers: every member is listed with id and name, no email,
	// no last sign-in.
	for _, u := range []policyUser{member, viewer} {
		rows := h.listMembers(u, tid, "")
		if len(rows) != len(all) {
			t.Fatalf("%s sees %d members, want %d", u.role, len(rows), len(all))
		}
		for _, m := range rows {
			if m.UserID == "" || m.Name == "" {
				t.Errorf("%s: member row without id or name: %+v", u.role, m)
			}
			if m.Email != nil || m.LastLoginAt != nil {
				t.Errorf("%s sees the email or last sign-in of %s", u.role, m.UserID)
			}
		}
		// The basic (no include=user) listing never carried emails; it still works.
		if body := h.expect(u, http.MethodGet, "/api/v1/tenants/"+tid+"/members", "", http.StatusOK); strings.Contains(body, "@it.test") {
			t.Errorf("%s basic member list carries an email: %s", u.role, body)
		}
		// A search cannot confirm an address either.
		if rows := h.listMembers(u, tid, "&search=authzpol-"+owner.id[:8]); len(rows) != 0 {
			t.Errorf("%s: email search matched %d members", u.role, len(rows))
		}
		if rows := h.listMembers(u, tid, "&search=Authz"); len(rows) != len(all) {
			t.Errorf("%s: name search matched %d members, want %d", u.role, len(rows), len(all))
		}
	}

	// Owners and admins see the directory.
	for _, u := range []policyUser{owner, admin} {
		rows := h.listMembers(u, tid, "")
		if len(rows) != len(all) {
			t.Fatalf("%s sees %d members, want %d", u.role, len(rows), len(all))
		}
		for _, m := range rows {
			if m.Email == nil || !strings.HasSuffix(*m.Email, "@it.test") {
				t.Errorf("%s does not see the email of %s", u.role, m.UserID)
			}
			if m.UserID == owner.id && m.LastLoginAt == nil {
				t.Errorf("%s does not see the owner's last sign-in", u.role)
			}
		}
		if rows := h.listMembers(u, tid, "&search=authzpol-"+owner.id[:8]); len(rows) != 1 {
			t.Errorf("%s: email search matched %d members, want 1", u.role, len(rows))
		}
	}

	// Another tenant's owner cannot list this tenant's members; a non-member
	// gets the unknown-organization 404, so the URL does not reveal that the
	// organization exists.
	outsider := h.member(h.tenant(), "owner")
	h.expect(outsider, http.MethodGet, "/api/v1/tenants/"+tid+"/members?include=user", "", http.StatusNotFound)
}
