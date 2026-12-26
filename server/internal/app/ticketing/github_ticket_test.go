package ticketing

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// --- fakes -----------------------------------------------------------------

type fakeFindingRepo struct {
	vulnerability.FindingRepository // embed: only override what we use
	finding                         *vulnerability.Finding
	updated                         []string
	updateCalls                     int
	findingUpdates                  int
	uriLookupFails                  bool
}

func (f *fakeFindingRepo) GetByID(_ context.Context, _, _ shared.ID) (*vulnerability.Finding, error) {
	if f.finding == nil {
		return nil, shared.ErrNotFound
	}
	return f.finding, nil
}

func (f *fakeFindingRepo) ListIDsByWorkItemURI(context.Context, shared.ID, string, int) ([]shared.ID, error) {
	return []shared.ID{f.finding.ID()}, nil
}

func (f *fakeFindingRepo) UpdateWorkItemURIs(_ context.Context, _, _ shared.ID, uris []string) error {
	f.updateCalls++
	f.updated = uris
	return nil
}

func (f *fakeFindingRepo) GetByWorkItemURI(_ context.Context, _ shared.ID, _ string) (*vulnerability.Finding, error) {
	if f.uriLookupFails || f.finding == nil {
		return nil, shared.ErrNotFound
	}
	return f.finding, nil
}

func (f *fakeFindingRepo) Update(_ context.Context, _ *vulnerability.Finding) error {
	f.findingUpdates++
	return nil
}

type fakeIntegrationRepo struct {
	integration.Repository // embed
	list                   []*integration.Integration
}

func (f *fakeIntegrationRepo) ListByProvider(_ context.Context, _ integration.ID, _ integration.Provider) ([]*integration.Integration, error) {
	return f.list, nil
}

type fakeIssueCreator struct {
	calls      int
	gotTitle   string
	gotBody    string
	number     int
	url        string
	stateCalls int
	gotState   string
	gotOwner   string
	gotRepo    string
	gotNumber  int
}

func (f *fakeIssueCreator) CreateIssue(_ context.Context, _, _, title, body string, _ []string) (int, string, error) {
	f.calls++
	f.gotTitle = title
	f.gotBody = body
	return f.number, f.url, nil
}

func (f *fakeIssueCreator) UpdateIssueState(_ context.Context, owner, repo string, number int, state string) error {
	f.stateCalls++
	f.gotOwner, f.gotRepo, f.gotNumber, f.gotState = owner, repo, number, state
	return nil
}

// --- helpers ---------------------------------------------------------------

func connectedGitHubIntegration(t *testing.T, tenantID shared.ID) *integration.Integration {
	t.Helper()
	intg := integration.NewIntegration(
		shared.NewID(), tenantID, "gh", integration.CategorySCM,
		integration.ProviderGitHub, integration.AuthTypeToken,
	)
	intg.SetCredentials("ghp_plaintexttoken1234567890")
	intg.SetConnected()
	return intg
}

func newTestFinding(t *testing.T, src vulnerability.FindingSource) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(
		shared.NewID(), shared.NewID(), src, "betterleaks",
		vulnerability.SeverityHigh, "msg",
	)
	if err != nil {
		t.Fatalf("NewFinding: %v", err)
	}
	f.SetTitle("Hardcoded credential")
	f.SetDescription("found token AKIAIOSFODNN7EXAMPLE in source")
	return f
}

func newService(t *testing.T, fr *fakeFindingRepo, ir *fakeIntegrationRepo, ic *fakeIssueCreator) *GitHubTicketService {
	t.Helper()
	s := NewGitHubTicketService(fr, ir, nil, logger.NewNop())
	s.clientFactory = func(_, _ string) (issueCreator, error) { return ic, nil }
	return s
}

// --- tests -----------------------------------------------------------------

func TestGitHubTicket_HappyPath(t *testing.T) {
	tenantID := shared.NewID()
	finding := newTestFinding(t, vulnerability.FindingSourceSAST)
	fr := &fakeFindingRepo{finding: finding}
	ir := &fakeIntegrationRepo{list: []*integration.Integration{connectedGitHubIntegration(t, tenantID)}}
	ic := &fakeIssueCreator{number: 7, url: "https://github.com/octo/repo/issues/7"}
	s := newService(t, fr, ir, ic)

	info, err := s.CreateTicketFromFinding(context.Background(), GitHubTicketInput{
		TenantID:  tenantID.String(),
		FindingID: finding.ID().String(),
		Owner:     "octo",
		Repo:      "repo",
	})
	if err != nil {
		t.Fatalf("CreateTicketFromFinding: %v", err)
	}
	if ic.calls != 1 {
		t.Errorf("CreateIssue called %d times, want 1", ic.calls)
	}
	if info.TicketKey != "#7" {
		t.Errorf("TicketKey = %q, want #7", info.TicketKey)
	}
	if info.TicketURL != ic.url {
		t.Errorf("TicketURL = %q, want %q", info.TicketURL, ic.url)
	}
	// the issue url must have been linked back onto the finding
	if len(fr.updated) != 1 || fr.updated[0] != ic.url {
		t.Errorf("work item uris = %v, want [%s]", fr.updated, ic.url)
	}
	// non-secret finding: description (redacted) must be present in the body
	if !strings.Contains(ic.gotBody, "[REDACTED]") {
		t.Errorf("body should redact the AWS key, got: %q", ic.gotBody)
	}
	if strings.Contains(ic.gotBody, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("body leaked the AWS key: %q", ic.gotBody)
	}
}

func TestGitHubTicket_Idempotent(t *testing.T) {
	tenantID := shared.NewID()
	finding := newTestFinding(t, vulnerability.FindingSourceSAST)
	finding.AddWorkItemURI("https://github.com/octo/repo/issues/3")
	fr := &fakeFindingRepo{finding: finding}
	ir := &fakeIntegrationRepo{list: []*integration.Integration{connectedGitHubIntegration(t, tenantID)}}
	ic := &fakeIssueCreator{number: 99, url: "https://github.com/octo/repo/issues/99"}
	s := newService(t, fr, ir, ic)

	info, err := s.CreateTicketFromFinding(context.Background(), GitHubTicketInput{
		TenantID:  tenantID.String(),
		FindingID: finding.ID().String(),
		Owner:     "octo",
		Repo:      "repo",
	})
	if err != nil {
		t.Fatalf("CreateTicketFromFinding: %v", err)
	}
	if ic.calls != 0 {
		t.Errorf("CreateIssue called %d times, want 0 (idempotent)", ic.calls)
	}
	if info.TicketURL != "https://github.com/octo/repo/issues/3" {
		t.Errorf("expected existing url, got %q", info.TicketURL)
	}
	if info.TicketKey != "#3" {
		t.Errorf("expected #3, got %q", info.TicketKey)
	}
	if fr.updateCalls != 0 {
		t.Errorf("idempotent path must not persist, updateCalls=%d", fr.updateCalls)
	}
}

func TestGitHubTicket_NoConnectedIntegration(t *testing.T) {
	tenantID := shared.NewID()
	finding := newTestFinding(t, vulnerability.FindingSourceSAST)
	fr := &fakeFindingRepo{finding: finding}
	// integration exists but is NOT connected
	intg := integration.NewIntegration(shared.NewID(), tenantID, "gh", integration.CategorySCM,
		integration.ProviderGitHub, integration.AuthTypeToken)
	intg.SetCredentials("tok")
	ir := &fakeIntegrationRepo{list: []*integration.Integration{intg}}
	ic := &fakeIssueCreator{}
	s := newService(t, fr, ir, ic)

	_, err := s.CreateTicketFromFinding(context.Background(), GitHubTicketInput{
		TenantID:  tenantID.String(),
		FindingID: finding.ID().String(),
		Owner:     "octo",
		Repo:      "repo",
	})
	if !errors.Is(err, ErrNoGitHubIntegration) {
		t.Fatalf("expected ErrNoGitHubIntegration, got %v", err)
	}
	if !errors.Is(err, shared.ErrValidation) {
		t.Errorf("ErrNoGitHubIntegration must wrap shared.ErrValidation (maps to 400)")
	}
	if ic.calls != 0 {
		t.Errorf("CreateIssue should not be called, got %d", ic.calls)
	}
}

func TestGitHubTicket_SecretFindingOmitsRawDescription(t *testing.T) {
	tenantID := shared.NewID()
	finding := newTestFinding(t, vulnerability.FindingSourceSecret)
	finding.SetDescription("raw secret value should NEVER appear: AKIAIOSFODNN7EXAMPLE")
	finding.SetSecretMaskedValue("AKIA****EXAMPLE")
	fr := &fakeFindingRepo{finding: finding}
	ir := &fakeIntegrationRepo{list: []*integration.Integration{connectedGitHubIntegration(t, tenantID)}}
	ic := &fakeIssueCreator{number: 1, url: "https://github.com/octo/repo/issues/1"}
	s := newService(t, fr, ir, ic)

	_, err := s.CreateTicketFromFinding(context.Background(), GitHubTicketInput{
		TenantID:  tenantID.String(),
		FindingID: finding.ID().String(),
		Owner:     "octo",
		Repo:      "repo",
	})
	if err != nil {
		t.Fatalf("CreateTicketFromFinding: %v", err)
	}
	if strings.Contains(ic.gotBody, "raw secret value should NEVER appear") {
		t.Errorf("secret finding body must omit raw description, got: %q", ic.gotBody)
	}
	if strings.Contains(ic.gotBody, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("secret finding body leaked the raw secret: %q", ic.gotBody)
	}
	// No preview leaves either (the outbound gate's secret rule).
	if strings.Contains(ic.gotBody, finding.SecretMaskedValue()) {
		t.Errorf("secret finding body carries the masked preview, got: %q", ic.gotBody)
	}
}

func TestGitHubTicket_ValidationErrors(t *testing.T) {
	s := newService(t, &fakeFindingRepo{}, &fakeIntegrationRepo{}, &fakeIssueCreator{})
	_, err := s.CreateTicketFromFinding(context.Background(), GitHubTicketInput{
		TenantID:  shared.NewID().String(),
		FindingID: shared.NewID().String(),
		Owner:     "",
		Repo:      "repo",
	})
	if !errors.Is(err, shared.ErrValidation) {
		t.Errorf("empty owner should be a validation error, got %v", err)
	}
}

// fakeApplier records the shared inbound calls.
type fakeApplier struct {
	applied   []vulnerability.FindingStatus
	requested []vulnerability.FindingStatus
	tenants   []shared.ID
	actors    []string
	refs      []string
	result    []shared.ID
}

func (a *fakeApplier) ApplyTicketStatus(_ context.Context, tenantID shared.ID, ids []shared.ID,
	target vulnerability.FindingStatus, integration, ref, actor string,
) (*InboundStatusOutcome, error) {
	if integration != "github" {
		return nil, errors.New("unexpected integration " + integration)
	}
	a.applied = append(a.applied, target)
	a.tenants = append(a.tenants, tenantID)
	a.actors = append(a.actors, actor)
	a.refs = append(a.refs, ref)
	return &InboundStatusOutcome{Applied: a.result}, nil
}

func (a *fakeApplier) RequestTicketDisposition(_ context.Context, tenantID shared.ID, ids []shared.ID,
	target vulnerability.FindingStatus, integration, ref, actor string,
) (*InboundRequestOutcome, error) {
	if integration != "github" {
		return nil, errors.New("unexpected integration " + integration)
	}
	a.requested = append(a.requested, target)
	a.tenants = append(a.tenants, tenantID)
	a.actors = append(a.actors, actor)
	return &InboundRequestOutcome{Requested: ids}, nil
}

type fakeWorkItems struct {
	ids    []shared.ID
	tenant shared.ID
	uri    string
}

func (w *fakeWorkItems) ListIDsByWorkItemURI(_ context.Context, tenantID shared.ID, uri string, _ int) ([]shared.ID, error) {
	w.tenant, w.uri = tenantID, uri
	return w.ids, nil
}

func newInboundService(t *testing.T, linked ...shared.ID) (*GitHubTicketService, *fakeApplier, *fakeWorkItems, *[]shared.ID) {
	t.Helper()
	fr := &fakeFindingRepo{}
	svc := NewGitHubTicketService(fr, &fakeIntegrationRepo{}, nil, logger.NewNop())
	ap := &fakeApplier{result: linked}
	wi := &fakeWorkItems{ids: linked}
	var hooked []shared.ID
	svc.SetInboundApplier(ap)
	svc.SetWorkItemFindingLister(wi)
	svc.SetFixClaimHook(func(_ context.Context, _ shared.ID, id shared.ID) error {
		hooked = append(hooked, id)
		return nil
	})
	return svc, ap, wi, &hooked
}

const issueURL = "https://github.com/o/r/issues/5"

// Closed as completed is a fix claim through the shared path for every
// linked finding, and the proof of fix is requested for each claimed one.
func TestHandleIssueEvent_CompletedIsAFixClaimWithProof(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	svc, ap, wi, hooked := newInboundService(t, a, b)
	tenant := shared.NewID()
	for _, reason := range []string{"completed", ""} {
		ap.applied, *hooked = nil, nil
		if err := svc.HandleIssueEvent(context.Background(), tenant, GitHubIssueEvent{
			Action: "closed", IssueURL: issueURL, StateReason: reason, Sender: "octocat",
		}); err != nil {
			t.Fatal(err)
		}
		if len(ap.applied) != 1 || ap.applied[0] != vulnerability.FindingStatusFixApplied || len(ap.requested) != 0 {
			t.Fatalf("reason %q: applied %v requested %v, want one fix claim", reason, ap.applied, ap.requested)
		}
		if len(*hooked) != 2 {
			t.Fatalf("reason %q: proof of fix requested for %d findings, want 2", reason, len(*hooked))
		}
	}
	if wi.tenant != tenant || wi.uri != issueURL || ap.tenants[0] != tenant {
		t.Fatal("the lookup and the move must be scoped to the delivery's tenant")
	}
	if ap.actors[0] != "octocat" || ap.refs[0] != "#5" {
		t.Fatalf("actor %q ref %q, want the sender login and #5", ap.actors[0], ap.refs[0])
	}
}

// Closed as not planned is never a fix claim: it opens a pending risk
// acceptance request (an approver decides) and queues no proof of fix.
func TestHandleIssueEvent_NotPlannedRequestsRiskAcceptance(t *testing.T) {
	svc, ap, _, hooked := newInboundService(t, shared.NewID())
	if err := svc.HandleIssueEvent(context.Background(), shared.NewID(), GitHubIssueEvent{
		Action: "closed", IssueURL: issueURL, StateReason: "not_planned",
	}); err != nil {
		t.Fatal(err)
	}
	if len(ap.applied) != 0 {
		t.Fatalf("not_planned applied %v; it must not claim a fix", ap.applied)
	}
	if len(ap.requested) != 1 || ap.requested[0] != vulnerability.FindingStatusAccepted {
		t.Fatalf("requested %v, want one risk acceptance request", ap.requested)
	}
	if len(*hooked) != 0 {
		t.Fatal("no proof of fix after a not planned close")
	}
}

// Duplicate and unknown close reasons, and unmapped actions, change nothing.
func TestHandleIssueEvent_DuplicateAndUnknownChangeNothing(t *testing.T) {
	svc, ap, _, _ := newInboundService(t, shared.NewID())
	for _, ev := range []GitHubIssueEvent{
		{Action: "closed", StateReason: "duplicate"},
		{Action: "closed", StateReason: "something_new"},
		{Action: "labeled"},
		{Action: "edited"},
	} {
		ev.IssueURL = issueURL
		if err := svc.HandleIssueEvent(context.Background(), shared.NewID(), ev); err != nil {
			t.Fatal(err)
		}
	}
	if len(ap.applied)+len(ap.requested) != 0 {
		t.Fatalf("applied %v requested %v, want nothing", ap.applied, ap.requested)
	}
}

// Reopened takes the Jira in-progress path (work resumed), no proof of fix.
func TestHandleIssueEvent_ReopenedIsInProgress(t *testing.T) {
	svc, ap, _, hooked := newInboundService(t, shared.NewID())
	if err := svc.HandleIssueEvent(context.Background(), shared.NewID(), GitHubIssueEvent{Action: "reopened", IssueURL: issueURL}); err != nil {
		t.Fatal(err)
	}
	if len(ap.applied) != 1 || ap.applied[0] != vulnerability.FindingStatusInProgress || len(*hooked) != 0 {
		t.Fatalf("applied %v hooked %d, want in_progress and no proof", ap.applied, len(*hooked))
	}
}

// Without the shared path nothing is applied (fail closed), and an issue no
// finding is linked to is ignored.
func TestHandleIssueEvent_FailClosedAndUnlinked(t *testing.T) {
	fr := &fakeFindingRepo{finding: newTestFinding(t, vulnerability.FindingSourceSCA)}
	svc := NewGitHubTicketService(fr, &fakeIntegrationRepo{}, nil, logger.NewNop())
	if err := svc.HandleIssueEvent(context.Background(), shared.NewID(), GitHubIssueEvent{Action: "closed", IssueURL: issueURL}); err != nil {
		t.Fatal(err)
	}
	if fr.findingUpdates != 0 {
		t.Fatal("without the applier a finding was written")
	}

	svc2, ap, _, _ := newInboundService(t)
	if err := svc2.HandleIssueEvent(context.Background(), shared.NewID(), GitHubIssueEvent{Action: "closed", IssueURL: issueURL}); err != nil {
		t.Fatal(err)
	}
	if len(ap.applied) != 0 {
		t.Fatal("an unlinked issue moved findings")
	}
}

// A sender that is not a login's shape is not recorded.
func TestGitHubLogin(t *testing.T) {
	for in, want := range map[string]string{
		"octocat": "octocat", "dependabot[bot]": "dependabot[bot]",
		"<script>": "", "a b": "", "": "", strings.Repeat("a", 40): "",
	} {
		if got := githubLogin(in); got != want {
			t.Errorf("githubLogin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSyncFindingStatus_ClosedFindingClosesIssue(t *testing.T) {
	tenantID := shared.NewID()
	f := newTestFinding(t, vulnerability.FindingSourceSCA)
	f.AddWorkItemURI("https://github.com/octo/repo/issues/7")
	// Move to a closed-category status: new → confirmed → duplicate.
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatalf("to confirmed: %v", err)
	}
	if err := f.MarkAsDuplicate(shared.NewID()); err != nil {
		t.Fatalf("to duplicate: %v", err)
	}
	ir := &fakeIntegrationRepo{list: []*integration.Integration{connectedGitHubIntegration(t, tenantID)}}
	ic := &fakeIssueCreator{}
	s := newService(t, &fakeFindingRepo{finding: f}, ir, ic)

	if err := s.SyncFindingStatus(context.Background(), tenantID, f.ID()); err != nil {
		t.Fatalf("SyncFindingStatus: %v", err)
	}
	if ic.stateCalls != 1 || ic.gotState != "closed" {
		t.Fatalf("expected one close, got calls=%d state=%q", ic.stateCalls, ic.gotState)
	}
	if ic.gotOwner != "octo" || ic.gotRepo != "repo" || ic.gotNumber != 7 {
		t.Fatalf("wrong issue target: %s/%s#%d", ic.gotOwner, ic.gotRepo, ic.gotNumber)
	}
}

func TestSyncFindingStatus_OpenFindingReopensIssue(t *testing.T) {
	tenantID := shared.NewID()
	f := newTestFinding(t, vulnerability.FindingSourceSCA) // status "new" = open
	f.AddWorkItemURI("https://github.com/octo/repo/issues/9")
	ir := &fakeIntegrationRepo{list: []*integration.Integration{connectedGitHubIntegration(t, tenantID)}}
	ic := &fakeIssueCreator{}
	s := newService(t, &fakeFindingRepo{finding: f}, ir, ic)

	if err := s.SyncFindingStatus(context.Background(), tenantID, f.ID()); err != nil {
		t.Fatalf("SyncFindingStatus: %v", err)
	}
	if ic.stateCalls != 1 || ic.gotState != "open" {
		t.Fatalf("expected one open, got calls=%d state=%q", ic.stateCalls, ic.gotState)
	}
}

func TestSyncFindingStatus_NoGitHubLinkNoop(t *testing.T) {
	tenantID := shared.NewID()
	f := newTestFinding(t, vulnerability.FindingSourceSCA)
	f.AddWorkItemURI("https://org.atlassian.net/browse/SEC-1") // jira, not github
	ic := &fakeIssueCreator{}
	s := newService(t, &fakeFindingRepo{finding: f}, &fakeIntegrationRepo{}, ic)

	if err := s.SyncFindingStatus(context.Background(), tenantID, f.ID()); err != nil {
		t.Fatalf("SyncFindingStatus: %v", err)
	}
	if ic.stateCalls != 0 {
		t.Fatalf("no github link → must not touch any issue, got %d", ic.stateCalls)
	}
}

// TestBuildIssueBody_IncludesMobilizationBrief asserts the CTEM Mobilization
// brief (definition of done + acceptable fixes) is carried into the GitHub
// issue body when the finding's remediation supplies it.
func TestBuildIssueBody_IncludesMobilizationBrief(t *testing.T) {
	f := newTestFinding(t, vulnerability.FindingSourceSAST)
	f.SetRemediation(&vulnerability.FindingRemediation{
		SuccessCriteria:    "scanner reports 0 instances on main for 2 scans",
		VerificationMethod: "re-run the SAST scan on main",
		PreferredFix:       "parameterize the SQL query",
		AlternativeFixes:   []string{"use an ORM", "add an allow-list validator"},
	})

	body := buildIssueBody(f, DataFlowSection{})

	for _, want := range []string{
		"Definition of done:", "scanner reports 0 instances on main for 2 scans",
		"Verification:", "re-run the SAST scan on main",
		"Acceptable fixes:", "Preferred: parameterize the SQL query",
		"Alternative: use an ORM", "Alternative: add an allow-list validator",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("issue body missing %q\nbody:\n%s", want, body)
		}
	}
}

// TestBuildIssueBody_SecretFindingKeepsBriefButNotSecret asserts that even for
// secret findings (where the raw description is omitted) the operator-entered
// Mobilization brief is still included — it carries no secret material.
func TestBuildIssueBody_SecretFindingKeepsBriefButNotSecret(t *testing.T) {
	f := newTestFinding(t, vulnerability.FindingSourceSecret)
	f.SetDescription("raw secret value should NEVER appear: AKIAIOSFODNN7EXAMPLE")
	f.SetSecretMaskedValue("AKIA****EXAMPLE")
	f.SetRemediation(&vulnerability.FindingRemediation{
		SuccessCriteria: "credential rotated and revoked",
	})

	body := buildIssueBody(f, DataFlowSection{})

	if strings.Contains(body, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("secret leaked into body: %q", body)
	}
	if !strings.Contains(body, "Definition of done:") || !strings.Contains(body, "credential rotated and revoked") {
		t.Errorf("secret finding body should still carry the mobilization brief, got: %q", body)
	}
}
