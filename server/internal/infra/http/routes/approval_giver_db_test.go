package routes

// The person who gave an AI agent its work does not approve what that agent
// requests (docs/specs/via-person-and-names.md, R4 to R6).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type giverHarness struct {
	*approvalsBulkHarness
	org     string
	aiAgent shared.ID
}

// newGiverHarness is an organization with one AI agent.
func newGiverHarness(t *testing.T) *giverHarness {
	h := &giverHarness{approvalsBulkHarness: newApprovalsBulkHarness(t), aiAgent: shared.NewID()}
	db := &postgres.DB{DB: h.db}
	h.svc.SetAIAgentChecker(postgres.NewAIAnalysisRepository(db))
	h.svc.SetSeverityRequestRepository(postgres.NewSeverityRequestRepository(db))
	h.org = h.approvalsBulkHarness.org()
	id := h.aiAgent.String()
	h.exec(`INSERT INTO users (id, email, name, kind, service_tenant_id) VALUES ($1, $2, 'Triage helper', 'service', $3)`,
		id, "svc-"+id+"@service-accounts.invalid", h.org)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, id, h.org)
	h.exec(`DELETE FROM user_roles WHERE user_id = $1`, id)
	h.exec(`INSERT INTO ai_agents (user_id, tenant_id, preset, attest_due_at) VALUES ($1, $2, 'triage', now() + interval '90 days')`, id, h.org)
	return h
}

// run is the context of an agent run that by gave (nil: it ran by itself and
// responsible answers for it).
func (h *giverHarness) run(by *policyUser, responsible policyUser) context.Context {
	p := aidom.Provenance{TenantID: shared.MustIDFromString(h.org), AIAgentID: h.aiAgent, AIAgentName: "Triage helper", RunID: shared.NewID(),
		Accountable: []aidom.OwnerRef{{Kind: aidom.OwnerUser, ID: shared.MustIDFromString(responsible.id), Name: "Example Person"}}}
	if by != nil {
		id := shared.MustIDFromString(by.id)
		p.TriggeredBy = &id
	}
	return aidom.WithProvenance(context.Background(), p)
}

// asks files the agent's false-positive request.
func (h *giverHarness) asks(ctx context.Context, findingID string) string {
	h.t.Helper()
	a, err := h.svc.RequestApproval(ctx, finding.RequestApprovalInput{TenantID: h.org, FindingID: findingID, RequestedStatus: "false_positive",
		Justification: "the banner is a fixture", RequestedBy: h.aiAgent.String(), ClosureReason: "test_or_example_code", WrittenByAI: true})
	if err != nil {
		h.t.Fatal(err)
	}
	if a.Status != vulnerability.ApprovalStatusPending {
		h.t.Fatalf("the agent's request is %s, want pending", a.Status)
	}
	return a.ID.String()
}

func (h *giverHarness) stays(findingID, want string) {
	h.t.Helper()
	if st := findingStatusOf(h.findingApprovalHarness, findingID); st != want {
		h.t.Fatalf("finding is %s, want %s", st, want)
	}
}

// saysWhy: the refusal names its reason, not the one for an own request.
func (h *giverHarness) saysWhy(body string) {
	h.t.Helper()
	if !strings.Contains(body, "APPROVAL_BY_GIVER") {
		h.t.Fatalf("refusal does not say why: %s", body)
	}
}

func TestApprovalByGiver_Refused_DB(t *testing.T) {
	h := newGiverHarness(t)
	giver, other := h.member(h.org, "admin"), h.member(h.org, "admin")
	f, _ := h.findingOnAsset(h.org, "low")
	id := h.asks(h.run(&giver, giver), f)
	_, body := h.approve(giver, id, http.StatusForbidden)
	h.saysWhy(body)
	h.stays(f, "confirmed")
	h.approve(other, id, http.StatusOK)
	h.stays(f, "false_positive")
}

func TestApprovalByGiver_Group_DB(t *testing.T) {
	h := newGiverHarness(t)
	giver, other := h.member(h.org, "admin"), h.member(h.org, "admin")
	f1, _ := h.findingOnAsset(h.org, "low")
	f2, _ := h.findingOnAsset(h.org, "low")
	res, err := h.svc.RequestGroupException(h.run(&giver, giver), finding.GroupExceptionInput{
		TenantID: shared.MustIDFromString(h.org), SourceType: vulnerability.ApprovalBatchSourceVulnerabilities,
		SourceID: shared.NewID(), SourceLabel: "CVE-2026-0001", RequestedStatus: "false_positive", ClosureReason: "detection_error",
		FindingIDs:    []shared.ID{shared.MustIDFromString(f1), shared.MustIDFromString(f2)},
		Justification: "the scanner matched a banner", RequestedBy: h.aiAgent})
	if err != nil {
		t.Fatal(err)
	}
	url := "/api/v1/approvals/batches/" + res.Batch.ID.String() + "/approve"
	h.saysWhy(h.expect(giver, http.MethodPost, url, "", http.StatusForbidden))
	h.stays(f1, "confirmed")
	h.expect(other, http.MethodPost, url, "", http.StatusOK)
	h.stays(f1, "false_positive")
	h.stays(f2, "false_positive")
}

func TestApprovalByGiver_Severity_DB(t *testing.T) {
	h := newGiverHarness(t)
	giver, other := h.member(h.org, "admin"), h.member(h.org, "admin")
	f, _ := h.findingOnAsset(h.org, "high")
	res, err := h.svc.ChangeFindingSeverity(h.run(&giver, giver), finding.ChangeSeverityInput{
		TenantID: h.org, FindingID: f, ActorID: h.aiAgent.String(), Severity: "low", Reason: "the impact is low"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Applied || res.Request == nil {
		t.Fatal("the agent lowered a severity without a person")
	}
	url := "/api/v1/findings/" + f + "/severity-requests/" + res.Request.ID.String() + "/approve"
	h.saysWhy(h.expect(giver, http.MethodPost, url, "", http.StatusForbidden))
	h.expect(other, http.MethodPost, url, "", http.StatusOK)
}

// Work that ran by itself: whoever answers for the agent may approve it.
func TestApprovalByResponsible_DB(t *testing.T) {
	h := newGiverHarness(t)
	responsible := h.member(h.org, "admin")
	h.member(h.org, "admin")
	f, _ := h.findingOnAsset(h.org, "low")
	h.approve(responsible, h.asks(h.run(nil, responsible), f), http.StatusOK)
	h.stays(f, "false_positive")
}

// The only active member gave the work: not on the ordinary path, but as they
// approve their own request, with a reason, a code and a mark.
func TestApprovalByGiver_SoleOwner_DB(t *testing.T) {
	h := newGiverHarness(t)
	owner := h.member(h.org, "owner")
	f, _ := h.findingOnAsset(h.org, "low")
	id := h.asks(h.run(&owner, owner), f)
	_, body := h.approve(owner, id, http.StatusForbidden)
	h.saysWhy(body)
	url := "/api/v1/approvals/" + id + "/self-approve"
	h.expect(owner, http.MethodPost, url, soloBody("999999"), http.StatusForbidden)
	h.stays(f, "confirmed")
	h.expect(owner, http.MethodPost, url, soloBody("111111"), http.StatusOK)
	h.stays(f, "false_positive")
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE id = $1 AND self_approved AND self_approval_reason <> ''`, id); n != 1 {
		t.Fatal("not marked as approved alone")
	}
}
