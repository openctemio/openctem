package routes

// Keeping a decision under review
// (server/docs/architecture/finding-status-lifecycle.md, "Keep the decision"):
// a person with findings:approve says the decision still holds; every open
// review flag clears with a timeline entry and an audit row, the decision
// stands. The asker of a two-person decision cannot keep it alone, a note is
// required, another organization and a member outside the data scope get
// 404, a member without findings:approve 403.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func (h *approvalPolicyHarness) raiseReview(tenantID, findingID, status, reason string) {
	h.t.Helper()
	h.exec(`INSERT INTO finding_decision_reviews (tenant_id, finding_id, decision_status, reason, evidence)
	        VALUES ($1, $2, $3, $4, '{"signals":["kev_added"]}')`, tenantID, findingID, status, reason)
}

// aiKeeper says one user is an AI agent of the organization.
type aiKeeper struct{ id string }

func (a aiKeeper) IsAIAgent(_ context.Context, _, user shared.ID) (bool, error) {
	return user.String() == a.id, nil
}

func TestKeepDecision_DB(t *testing.T) {
	h := newApprovalPolicyHarness(t)
	h.svc.SetDecisionKeepStore(postgres.NewFindingDecisionKeepRepository(&postgres.DB{DB: h.db}))
	// The data scope the server wires: the caller is the request's user.
	h.svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(&postgres.DB{DB: h.db}), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx), IsOwner: middleware.IsOwner(ctx)}
	}, logger.NewNop()))
	org, other := h.tenantWithFindings(), h.tenantWithFindings()
	requester, approver, keeper := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	outsider := h.member(other, "admin")
	reader := h.member(org, "member")
	h.grantCustomRole(&reader, org, string(permission.FindingsRead))
	bot := h.member(org, "admin")
	h.svc.SetAIAgentChecker(aiKeeper{id: bot.id})
	unscoped := h.member(org, "member")
	h.grantCustomRole(&unscoped, org, string(permission.FindingsRead), string(permission.FindingsApprove))

	// A false positive two people decided, flagged for a second look.
	f, _ := h.findingOnAsset(org, "low")
	status, single, id := requestFP(h.findingApprovalHarness, requester, f)
	if status != "pending" || single {
		t.Fatalf("two-person request: %s %v", status, single)
	}
	h.approve(approver, id, http.StatusOK)
	h.raiseReview(org, f, "false_positive", "material_change_single_person")

	reviews := "/api/v1/findings/" + f + "/decision-reviews/"
	keep := "/api/v1/findings/" + f + "/decision-reviews/keep"
	body := `{"note":"the input is still a constant; checked the new code"}`

	var list struct {
		Items []struct {
			Reason, DecisionStatus string
			Signals                []string
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(h.expect(keeper, http.MethodGet, reviews, "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].Reason != "material_change_single_person" || len(list.Items[0].Signals) != 1 {
		t.Fatalf("open reviews: %+v", list.Items)
	}

	// Refusals: another organization and a member outside the data scope
	// learn nothing (404); a reader cannot keep (403); the asker of a
	// two-person decision cannot keep it alone (403); a note is required.
	h.expect(outsider, http.MethodGet, reviews, "", http.StatusNotFound)
	h.expect(outsider, http.MethodPost, keep, body, http.StatusNotFound)
	h.expect(unscoped, http.MethodGet, reviews, "", http.StatusNotFound)
	h.expect(unscoped, http.MethodPost, keep, body, http.StatusNotFound)
	h.expect(reader, http.MethodPost, keep, body, http.StatusForbidden)
	if out := h.expect(requester, http.MethodPost, keep, body, http.StatusForbidden); !strings.Contains(out, "KEEP_NEEDS_ANOTHER_PERSON") {
		t.Fatalf("asker keeping alone: %s", out)
	}
	h.expect(keeper, http.MethodPost, keep, `{"note":"ok"}`, http.StatusBadRequest)
	// An AI agent never keeps a decision.
	if out := h.expect(bot, http.MethodPost, keep, body, http.StatusForbidden); !strings.Contains(out, "KEEP_NOT_BY_AI") {
		t.Fatalf("AI agent keeping: %s", out)
	}
	if n := h.countRows(`SELECT COUNT(*) FROM finding_decision_reviews WHERE finding_id = $1 AND cleared_at IS NULL`, f); n != 1 {
		t.Fatal("a refused keep cleared the flag")
	}

	// Another person keeps it: the flag clears, the decision stands, the
	// timeline and the audit log say who and why.
	var kept struct {
		Cleared []string `json:"cleared"`
	}
	if err := json.Unmarshal([]byte(h.expect(keeper, http.MethodPost, keep, body, http.StatusOK)), &kept); err != nil {
		t.Fatal(err)
	}
	if len(kept.Cleared) != 1 || kept.Cleared[0] != "material_change_single_person" {
		t.Fatalf("cleared: %v", kept.Cleared)
	}
	if st := findingStatusOf(h.findingApprovalHarness, f); st != "false_positive" {
		t.Fatalf("keeping changed the decision: %s", st)
	}
	if n := h.countRows(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'decision_review'
		AND changes->>'action' = 'kept' AND actor_id = $2 AND changes->>'note' LIKE 'the input is still%'`, f, keeper.id); n != 1 {
		t.Fatal("no timeline entry for the kept decision")
	}
	if n := h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding_approval.decision_kept'
		AND resource_id = $2 AND actor_id = $3`, org, f, keeper.id); n != 1 {
		t.Fatal("keeping is not audited")
	}
	if err := json.Unmarshal([]byte(h.expect(keeper, http.MethodGet, reviews, "", http.StatusOK)), &list); err != nil || len(list.Items) != 0 {
		t.Fatalf("open reviews after keeping: %+v %v", list.Items, err)
	}
	// Nothing left to keep.
	h.expect(keeper, http.MethodPost, keep, body, http.StatusConflict)

	// A decision its asker made alone may be kept by that person.
	setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"off"}`)
	alone, _ := h.findingOnAsset(org, "low")
	if status, single, _ := requestFP(h.findingApprovalHarness, requester, alone); status != "approved" || !single {
		t.Fatalf("single-person decision: %s %v", status, single)
	}
	h.raiseReview(org, alone, "false_positive", "ioc_match")
	h.expect(requester, http.MethodPost, "/api/v1/findings/"+alone+"/decision-reviews/keep", body, http.StatusOK)
}
