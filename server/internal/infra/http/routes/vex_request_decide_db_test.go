package routes

import (
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Who may decide a request a VEX statement made on work in progress: a person
// with the right to approve who sees the finding, in its own organization.
// Nobody can mark their own request as made by VEX.
func TestVEXRequest_WhoDecides_DB(t *testing.T) {
	h := newApprovalPolicyHarness(t)
	org, other := h.tenantWithFindings(), h.tenantWithFindings()
	owner, admin, asker := h.member(org, "owner"), h.member(org, "admin"), h.member(org, "admin")
	reader, foreign := h.member(org, "member"), h.member(other, "owner")
	h.customRoleMember(reader, org, permission.FindingsRead, permission.FindingsRequest)

	fid := h.newFinding(org, "medium")
	h.exec(`UPDATE findings SET status = 'in_progress' WHERE id = $1`, fid)

	// The mark in a body changes nothing: the move is refused, nothing is kept.
	h.expect(asker, http.MethodPost, "/api/v1/findings/"+fid+"/approvals/",
		`{"requested_status":"false_positive","closure_reason":"detection_error","justification":"mine","requested_by_actor":"vex"}`,
		http.StatusBadRequest)
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE finding_id = $1`, fid); n != 0 {
		t.Fatalf("%d requests kept from a refused body", n)
	}
	// On a finding a person may ask about, the request is theirs, not VEX's.
	open := h.newFinding(org, "medium")
	h.expect(asker, http.MethodPost, "/api/v1/findings/"+open+"/approvals/",
		`{"requested_status":"false_positive","closure_reason":"detection_error","justification":"mine","requested_by_actor":"vex"}`,
		http.StatusCreated)
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE finding_id = $1 AND requested_by_actor IS NULL
		AND requested_by = $2`, open, asker.id); n != 1 {
		t.Fatal("the request does not name the person who made it")
	}

	h.exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by_actor, justification, status)
		VALUES ($1, $2, 'false_positive', 'vex', 'not affected', 'pending')`, org, fid)
	var id string
	if err := h.db.QueryRowContext(t.Context(), `SELECT id::text FROM finding_status_approvals WHERE finding_id = $1`, fid).Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/approvals/" + id + "/approve"
	h.expect(foreign, http.MethodPost, path, "", http.StatusNotFound)
	h.expect(reader, http.MethodPost, path, "", http.StatusForbidden)
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE id = $1 AND status = 'pending' AND version = 1`, id); n != 1 {
		t.Fatal("a refused person changed the request")
	}
	// Two people sign: a statement's request needs one more than the tier.
	h.expect(owner, http.MethodPost, path, "", http.StatusOK)
	if n := h.countRows(`SELECT COUNT(*) FROM findings WHERE id = $1 AND status = 'in_progress'`, fid); n != 1 {
		t.Fatal("one signature moved the finding")
	}
	h.expect(admin, http.MethodPost, path, "", http.StatusOK)
	if n := h.countRows(`SELECT COUNT(*) FROM findings WHERE id = $1 AND status = 'false_positive'`, fid); n != 1 {
		t.Fatal("the approved request did not move the finding")
	}
}
