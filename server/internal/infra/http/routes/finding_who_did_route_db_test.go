package routes

// Who took each step reaches only somebody who may open the finding, and never
// as an address (docs/specs/reviewer-and-fixer.md).

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestFindingWhoDid_FollowsTheDataScope(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.exec(`UPDATE users SET name = 'Stepper Person' WHERE id = $1`, h.owner.String())
	report := func(finding shared.ID) {
		h.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, finding.String())
		h.exec(`INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, source, changes)
			VALUES ($1, $2, $3, 'status_changed', $4, 'user', 'api', '{"old_status":"confirmed","new_status":"fix_applied"}')`,
			shared.NewID().String(), h.tenant.String(), finding.String(), h.owner.String())
	}
	report(h.findingA)
	report(h.findingB)

	member := flCaller{"memberA", h.memberA, false}
	status, _, body := h.listFindingsPath(t, member, "/api/v1/findings/"+h.findingA.String())
	if status != http.StatusOK || !strings.Contains(body, `"fix_reported"`) || !strings.Contains(body, "Stepper Person") {
		t.Errorf("in scope = %d %.600s, want the name of who reported the fix", status, body)
	}
	if strings.Contains(body, "@") {
		t.Errorf("an address in the finding: %.600s", body)
	}
	status, _, body = h.listFindingsPath(t, member, "/api/v1/findings/"+h.findingB.String())
	if status != http.StatusNotFound || strings.Contains(body, "Stepper Person") {
		t.Errorf("out of scope = %d %.300s, want 404 and no name", status, body)
	}
}
