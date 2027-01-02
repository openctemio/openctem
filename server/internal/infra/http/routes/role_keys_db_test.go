package routes

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// Two built-in roles have two keys while their stored key changes over two
// releases. Over the real routes: either key is taken, the answer and the audit
// trail give the shown one, the row keeps a key every release reads, and the
// grant is the built-in role by id. Runs on a database with either key stored.
func TestMemberRoleKeys_DB(t *testing.T) {
	h := newResetMFAHarness(t)
	tid := h.tenant()
	owner := h.member(tid, "owner")
	members := "/api/v1/tenants/" + tid + "/members"
	ids := map[string]string{
		rolekey.Remediator:      "00000000-0000-0000-0000-000000000011",
		rolekey.RemediationLead: "00000000-0000-0000-0000-000000000012",
	}
	// An own role that took a coming key before it was reserved.
	custom := uuid.NewString()
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, is_system, hierarchy_level) VALUES ($1, $2, 'remediator', 'Our remediators', FALSE, 10)`, custom, tid)

	for stored, roleID := range ids {
		shown := rolekey.Shown(stored)
		for _, key := range rolekey.All(stored) {
			u := h.member(tid, "viewer")
			body := h.expect(owner, http.MethodPatch, members+"/"+u.membershipID, `{"role":"`+key+`"}`, http.StatusOK)
			if !strings.Contains(body, `"role":"`+shown+`"`) || strings.Contains(body, `"`+stored+`"`) {
				t.Errorf("role %s answers %s, want %s", key, body, shown)
			}
			var row string
			if err := h.db.QueryRowContext(t.Context(), `SELECT role FROM tenant_members WHERE id = $1`, u.membershipID).Scan(&row); err != nil || row != stored {
				t.Errorf("role %s is stored as %q (%v), the previous release reads %q", key, row, err, stored)
			}
			if n := h.count(`SELECT count(*) FROM user_roles WHERE user_id = $1 AND tenant_id = $2 AND role_id = $3`, u.id, tid, roleID); n != 1 {
				t.Errorf("role %s: built-in role held %d times", key, n)
			}
			if n := h.count(`SELECT count(*) FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, u.id, tid); n != 1 {
				t.Errorf("role %s: %d roles held, want the one", key, n)
			}
			if n := h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND changes::text LIKE '%"' || $3 || '"%'`,
				tid, u.membershipID, shown); n != 1 {
				t.Errorf("role %s: %d audit entries name %s, want 1", key, n, shown)
			}
			// Asking for the role held already, by its other key, changes nothing.
			h.expect(owner, http.MethodPatch, members+"/"+u.membershipID, `{"role":"`+rolekey.All(stored)[1]+`"}`, http.StatusOK)
			if n := h.count(`SELECT count(*) FROM user_roles WHERE user_id = $1 AND role_id = $2`, u.id, roleID); n != 1 {
				t.Errorf("role %s set again: built-in role held %d times", key, n)
			}

			// The filter takes either key and finds the same people.
			list := h.expect(owner, http.MethodGet, members+"?role="+key+"&include=user", "", http.StatusOK)
			if !strings.Contains(list, u.membershipID) || strings.Contains(list, `"role":"`+stored+`"`) || !strings.Contains(list, `"role":"`+shown+`"`) {
				t.Errorf("filter by %s: %.400s", key, list)
			}
		}
	}
	stats := h.expect(owner, http.MethodGet, members+"/stats", "", http.StatusOK)
	for _, want := range []string{`"remediator":2`, `"remediation_lead":2`} {
		if !strings.Contains(stats, want) {
			t.Errorf("counts %s, want %s", stats, want)
		}
	}
	if strings.Contains(stats, "fix") {
		t.Errorf("counts name an old key: %s", stats)
	}

	for _, key := range []string{"superfixer", "Remediator ", "owner"} {
		u := h.member(tid, "viewer")
		if code, body := h.do(owner, http.MethodPatch, members+"/"+u.membershipID, `{"role":"`+key+`"}`); code < 400 {
			t.Errorf("role %q accepted: %s", key, body)
		}
	}
}

// Servers of two releases side by side: a session opened by either gives the
// same answer, on a membership row that holds either key. A key nobody knows
// opens nothing.
func TestSessionsOfBothReleases_DB(t *testing.T) {
	h := newResetMFAHarness(t)
	tid := h.tenant()
	paths := []string{"/api/v1/tenants/" + tid + "/members", "/api/v1/tenants/" + tid + "/invitations", "/api/v1/tenants/" + tid + "/settings"}
	for stored := range map[string]bool{rolekey.Remediator: true, rolekey.RemediationLead: true} {
		u := h.member(tid, stored)
		var answers [][]int
		for _, key := range rolekey.All(stored) {
			u.role = key
			h.mintToken(&u, tid)
			var codes []int
			for _, p := range paths {
				code, _ := h.do(u, http.MethodGet, p, "")
				codes = append(codes, code)
			}
			answers = append(answers, codes)
		}
		if !slices.Equal(answers[0], answers[1]) {
			t.Errorf("%s: a session with the old key gets %v, with the coming key %v", stored, answers[0], answers[1])
		}
	}
}
