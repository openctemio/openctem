package jira

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// memPolicyRepo is an in-memory ticketpolicy.Repository.
type memPolicyRepo struct {
	policy   *ticketpolicy.Policy
	holds    map[shared.ID]ticketpolicy.Hold
	reserved int
	puts     int
	due      []ticketpolicy.Candidate

	mu     sync.Mutex
	locks  map[shared.ID]*sync.Mutex
	noLock bool // set to see the double filing the lock prevents

	hmu     sync.Mutex             // holds, when touched from two goroutines
	finding *vulnerability.Finding // WaitingHolds reads its current signals
}

func newMemPolicyRepo(p *ticketpolicy.Policy) *memPolicyRepo {
	return &memPolicyRepo{policy: p, holds: map[shared.ID]ticketpolicy.Hold{}}
}

func (m *memPolicyRepo) Get(context.Context, shared.ID, shared.ID) (ticketpolicy.Policy, error) {
	if m.policy == nil {
		return ticketpolicy.Default(), nil
	}
	return *m.policy, nil
}
func (m *memPolicyRepo) Save(_ context.Context, _, _ shared.ID, p ticketpolicy.Policy) (ticketpolicy.Policy, error) {
	p.UpdatedAt = time.Now()
	m.policy = &p
	return p, nil
}
func (m *memPolicyRepo) Stats(context.Context, shared.ID, shared.ID) (ticketpolicy.Stats, error) {
	return ticketpolicy.Stats{}, nil
}
func (m *memPolicyRepo) Preview(context.Context, shared.ID, shared.ID, ticketpolicy.Policy) (ticketpolicy.Preview, error) {
	return ticketpolicy.Preview{}, nil
}
func (m *memPolicyRepo) PutHold(_ context.Context, h ticketpolicy.Hold) error {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	m.puts++
	m.holds[h.FindingID] = h
	return nil
}
func (m *memPolicyRepo) DeleteHold(_ context.Context, _, _, f shared.ID) error {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	delete(m.holds, f)
	return nil
}
func (m *memPolicyRepo) DeleteFindingHolds(_ context.Context, _, f shared.ID) error {
	delete(m.holds, f)
	return nil
}
func (m *memPolicyRepo) ListFindingHolds(context.Context, shared.ID, shared.ID) ([]ticketpolicy.Hold, error) {
	return nil, nil
}
func (m *memPolicyRepo) DueHolds(context.Context, int, time.Duration) ([]ticketpolicy.Candidate, error) {
	return m.due, nil
}
func (m *memPolicyRepo) WaitingHolds(ctx context.Context, _ shared.ID, ids []shared.ID) ([]ticketpolicy.Candidate, error) {
	m.hmu.Lock()
	defer m.hmu.Unlock()
	out := []ticketpolicy.Candidate{}
	for _, id := range ids {
		h, ok := m.holds[id]
		if !ok || h.Reason != ticketpolicy.ReasonWaitingStatus || m.finding == nil || m.finding.ID() != id {
			continue
		}
		p, _ := m.Get(ctx, h.TenantID, h.IntegrationID)
		out = append(out, ticketpolicy.Candidate{Hold: h, Signals: ticketpolicy.SignalsOf(m.finding), Policy: p})
	}
	return out, nil
}
func (m *memPolicyRepo) LockFinding(_ context.Context, _, _, f shared.ID) (func(), error) {
	if m.noLock {
		return func() {}, nil
	}
	m.mu.Lock()
	if m.locks == nil {
		m.locks = map[shared.ID]*sync.Mutex{}
	}
	l, ok := m.locks[f]
	if !ok {
		l = &sync.Mutex{}
		m.locks[f] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock, nil
}
func (m *memPolicyRepo) Reserve(_ context.Context, _, _ shared.ID, dailyCap int) (bool, error) {
	if dailyCap > 0 && m.reserved >= dailyCap {
		return false, nil
	}
	m.reserved++
	return true, nil
}
func (m *memPolicyRepo) Release(context.Context, shared.ID, shared.ID) error {
	m.reserved--
	return nil
}
func (m *memPolicyRepo) PurgeDaily(context.Context, time.Duration) (int64, error) { return 0, nil }

func policyFixture(t *testing.T, sev vulnerability.Severity, p *ticketpolicy.Policy) (*PolicyGate, *siteClient, *memPolicyRepo, *vulnerability.Finding) {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", sev, "finding")
	if err != nil {
		t.Fatal(err)
	}
	client := &siteClient{intg: shared.NewID(), site: "https://a.atlassian.net"}
	s := newSync(&stubFindingRepo{finding: f}, client)
	m := DefaultMappingConfig()
	m.DefaultProjectKey = "SEC"
	s.SetMappingResolver(stubMappingResolver{mapping: m})
	repo := newMemPolicyRepo(p)
	return NewPolicyGate(s, repo, nil, logger.NewNop()), client, repo, f
}

func autoInput(f *vulnerability.Finding) CreateTicketInput {
	return CreateTicketInput{TenantID: f.TenantID().String(), FindingID: f.ID().String()}
}

// The defaults hold an info finding: nothing reaches Jira, a hold is kept.
func TestAutoCreate_BelowThresholdIsHeld(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityInfo, nil)
	info, held, err := g.AutoCreate(context.Background(), autoInput(f))
	if err != nil || info != nil || held == nil || held.Reason != ticketpolicy.ReasonBelowThreshold {
		t.Fatalf("got info=%v held=%+v err=%v", info, held, err)
	}
	if client.calls != 0 {
		t.Fatalf("tracker calls %d, want 0", client.calls)
	}
	if _, ok := repo.holds[f.ID()]; !ok || repo.reserved != 0 {
		t.Fatalf("hold %v reserved %d", repo.holds, repo.reserved)
	}
}

// A high finding passes, takes a slot and is created.
func TestAutoCreate_PassCreates(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, nil)
	repo.holds[f.ID()] = ticketpolicy.Hold{FindingID: f.ID(), Reason: ticketpolicy.ReasonBelowThreshold}
	info, held, err := g.AutoCreate(context.Background(), autoInput(f))
	if err != nil || held != nil || info == nil {
		t.Fatalf("got info=%v held=%+v err=%v", info, held, err)
	}
	if client.calls != 1 || repo.reserved != 1 || len(repo.holds) != 0 {
		t.Fatalf("calls %d reserved %d holds %d", client.calls, repo.reserved, len(repo.holds))
	}
}

// KEV lifts a low finding over the default policy.
func TestAutoCreate_KEVAlways(t *testing.T) {
	g, client, _, f := policyFixture(t, vulnerability.SeverityLow, nil)
	f.SetIsInKEV(true)
	if _, held, err := g.AutoCreate(context.Background(), autoInput(f)); err != nil || held != nil {
		t.Fatalf("held=%+v err=%v", held, err)
	}
	if client.calls != 1 {
		t.Fatalf("tracker calls %d, want 1", client.calls)
	}
}

// Over today's cap the finding is held with reason daily_cap.
func TestAutoCreate_DailyCap(t *testing.T) {
	p := ticketpolicy.Default()
	p.DailyCap = 1
	g, client, repo, f := policyFixture(t, vulnerability.SeverityCritical, &p)
	repo.reserved = 1
	_, held, err := g.AutoCreate(context.Background(), autoInput(f))
	if err != nil || held == nil || held.Reason != ticketpolicy.ReasonDailyCap {
		t.Fatalf("held=%+v err=%v", held, err)
	}
	if client.calls != 0 {
		t.Fatalf("tracker calls %d, want 0", client.calls)
	}
}

// A person's create below the threshold needs the confirmation.
func TestManualCreate_BelowThresholdNeedsConfirm(t *testing.T) {
	g, client, _, f := policyFixture(t, vulnerability.SeverityLow, nil)
	info, below, err := g.ManualCreate(context.Background(), autoInput(f), false)
	if err != nil || info != nil || below == nil {
		t.Fatalf("got info=%v below=%v err=%v", info, below, err)
	}
	if client.calls != 0 {
		t.Fatalf("tracker calls %d, want 0", client.calls)
	}
	info, below, err = g.ManualCreate(context.Background(), autoInput(f), true)
	if err != nil || info == nil || below == nil {
		t.Fatalf("confirmed: info=%v below=%v err=%v", info, below, err)
	}
	if client.calls != 1 {
		t.Fatalf("tracker calls %d, want 1", client.calls)
	}
}

// People are not counted against the cap; above the threshold no
// confirmation is asked.
func TestManualCreate_AboveThreshold(t *testing.T) {
	p := ticketpolicy.Default()
	p.DailyCap = 1
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, &p)
	repo.reserved = 1
	info, below, err := g.ManualCreate(context.Background(), autoInput(f), false)
	if err != nil || info == nil || below != nil || client.calls != 1 {
		t.Fatalf("info=%v below=%v err=%v calls=%d", info, below, err, client.calls)
	}
}

// The release job: a closed finding drops its hold, one still below stays,
// one that now passes is created through the automatic route.
func TestReleaseDue(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, nil)
	closed, below, pass := shared.NewID(), shared.NewID(), f.ID()
	mk := func(id shared.ID, s ticketpolicy.Signals) ticketpolicy.Candidate {
		repo.holds[id] = ticketpolicy.Hold{FindingID: id, Reason: ticketpolicy.ReasonBelowThreshold}
		return ticketpolicy.Candidate{Hold: repo.holds[id], Signals: s, Policy: ticketpolicy.Default()}
	}
	repo.due = []ticketpolicy.Candidate{
		mk(closed, ticketpolicy.Signals{Severity: "critical", Open: false}),
		mk(below, ticketpolicy.Signals{Severity: "low", PriorityClass: "P3", Open: true}),
		mk(pass, ticketpolicy.Signals{Severity: "high", Open: true}),
	}
	for i := range repo.due {
		repo.due[i].TenantID, repo.due[i].IntegrationID = f.TenantID(), client.intg
	}
	n, err := g.ReleaseDue(context.Background(), 10)
	if err != nil || n != 1 {
		t.Fatalf("created %d err %v", n, err)
	}
	if _, ok := repo.holds[closed]; ok {
		t.Fatal("closed finding kept its hold")
	}
	if _, ok := repo.holds[below]; !ok {
		t.Fatal("below-threshold hold removed")
	}
	if _, ok := repo.holds[pass]; ok || client.calls != 1 {
		t.Fatalf("passing hold kept=%v calls=%d", ok, client.calls)
	}
}

// A refused create is kept as create_failed with a platform-worded code and
// its slot is given back.
func TestReleaseDue_EgressRefusalKeepsHold(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, nil)
	g.sync.SetEgressGate(ticketing.NewEgressGate(nil, nil))
	cid := shared.NewID()
	f.SetPentestCampaignID(&cid)
	repo.holds[f.ID()] = ticketpolicy.Hold{FindingID: f.ID()}
	repo.due = []ticketpolicy.Candidate{{
		Hold:    ticketpolicy.Hold{TenantID: f.TenantID(), IntegrationID: client.intg, FindingID: f.ID()},
		Signals: ticketpolicy.Signals{Severity: "high", Open: true}, Policy: ticketpolicy.Default(),
	}}
	if n, _ := g.ReleaseDue(context.Background(), 10); n != 0 {
		t.Fatalf("created %d", n)
	}
	h := repo.holds[f.ID()]
	if h.Reason != ticketpolicy.ReasonCreateFailed || h.Detail == "" || repo.reserved != 0 || client.calls != 0 {
		t.Fatalf("hold %+v reserved %d calls %d", h, repo.reserved, client.calls)
	}
}

type disabledModules map[string]bool

func (d disabledModules) TenantDisabledModules(_ context.Context, tenantID string) map[string]bool {
	if d[tenantID] {
		return map[string]bool{moduledom.ModuleIntegrations: true}
	}
	return nil
}

// A tenant with the integrations module off creates nothing, and its holds
// are refreshed (checked_at) so they do not stay at the head of every run and
// starve other tenants' holds.
func TestReleaseDue_ModuleDisabledRefreshesHold(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, nil)
	g.SetModuleChecker(disabledModules{f.TenantID().String(): true})
	repo.due = []ticketpolicy.Candidate{{
		Hold:    ticketpolicy.Hold{TenantID: f.TenantID(), IntegrationID: client.intg, FindingID: f.ID(), Reason: ticketpolicy.ReasonBelowThreshold},
		Signals: ticketpolicy.Signals{Severity: "high", Open: true}, Policy: ticketpolicy.Default(),
	}}
	n, err := g.ReleaseDue(context.Background(), 10)
	if err != nil || n != 0 || client.calls != 0 || repo.reserved != 0 {
		t.Fatalf("created %d err %v calls %d reserved %d", n, err, client.calls, repo.reserved)
	}
	if h, ok := repo.holds[f.ID()]; !ok || repo.puts != 1 || h.Reason != ticketpolicy.ReasonBelowThreshold {
		t.Fatalf("hold %+v ok %v puts %d", h, ok, repo.puts)
	}
}

// slowSite is a tracker whose create takes a moment and which, like the real
// one, lists the issue on the finding once it is recorded.
type slowSite struct {
	*siteClient
	creates int32
}

func (c *slowSite) CreateIssue(context.Context, CreateIssueInput) (*CreateIssueResult, error) {
	atomic.AddInt32(&c.creates, 1)
	time.Sleep(60 * time.Millisecond)
	return &CreateIssueResult{Key: "SEC-1", BrowseURL: "https://a.atlassian.net/browse/SEC-1"}, nil
}

// persistingFindingRepo stores the work item URIs on the finding, as the
// real repository does.
type persistingFindingRepo struct {
	*stubFindingRepo
	mu sync.Mutex
}

func (r *persistingFindingRepo) UpdateWorkItemURIs(ctx context.Context, t, id shared.ID, uris []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finding.SetWorkItemURIs(uris)
	return r.stubFindingRepo.UpdateWorkItemURIs(ctx, t, id, uris)
}

// The workflow path and the hold release job can reach the same finding at
// once; the tracker must get one issue, not two. (With the per-finding lock
// disabled (noLock), both creates reach the tracker.)
func TestAutoCreateAndReleaseDoNotDoubleFile(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityHigh, "finding")
	if err != nil {
		t.Fatal(err)
	}
	client := &slowSite{siteClient: &siteClient{intg: shared.NewID(), site: "https://a.atlassian.net"}}
	s := newSync(&persistingFindingRepo{stubFindingRepo: &stubFindingRepo{finding: f}}, client)
	m := DefaultMappingConfig()
	m.DefaultProjectKey = "SEC"
	s.SetMappingResolver(stubMappingResolver{mapping: m})
	repo := newMemPolicyRepo(nil)
	g := NewPolicyGate(s, repo, nil, logger.NewNop())
	cand := ticketpolicy.Candidate{
		Hold:    ticketpolicy.Hold{TenantID: f.TenantID(), IntegrationID: client.intg, FindingID: f.ID(), Reason: ticketpolicy.ReasonBelowThreshold},
		Signals: ticketpolicy.Signals{Severity: "high", Open: true}, Policy: ticketpolicy.Default(),
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, _, err := g.AutoCreate(context.Background(), autoInput(f)); err != nil {
			t.Errorf("auto create: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := g.releaseOne(context.Background(), cand); err != nil {
			t.Errorf("release: %v", err)
		}
	}()
	wg.Wait()
	if got := atomic.LoadInt32(&client.creates); got != 1 {
		t.Fatalf("tracker creates = %d, want exactly 1", got)
	}
}

// githubCreator stands in for the GitHub issue service.
type githubCreator struct {
	intg  shared.ID
	calls int
}

func (g *githubCreator) IntegrationID(context.Context, shared.ID) (shared.ID, error) {
	return g.intg, nil
}
func (g *githubCreator) CreateTicketFromFinding(_ context.Context, in ticketing.GitHubTicketInput) (*ticketing.TicketInfo, error) {
	g.calls++
	if in.Route != ticketing.RouteAutomation {
		return nil, errors.New("not the automation route")
	}
	return &ticketing.TicketInfo{FindingID: in.FindingID, TicketKey: "#1", TicketURL: "https://github.example/o/r/issues/1"}, nil
}

func githubInput(f *vulnerability.Finding) ticketing.GitHubTicketInput {
	return ticketing.GitHubTicketInput{TenantID: f.TenantID().String(), FindingID: f.ID().String(), Owner: "o", Repo: "r"}
}

// The GitHub workflow path obeys the same policy and cap as Jira; its holds
// are answered, not stored (the release job files Jira issues only).
func TestAutoCreateGitHub(t *testing.T) {
	g, _, repo, f := policyFixture(t, vulnerability.SeverityInfo, nil)
	gh := &githubCreator{intg: shared.NewID()}
	info, held, err := g.AutoCreateGitHub(context.Background(), gh, githubInput(f))
	if err != nil || info != nil || held == nil || held.Reason != ticketpolicy.ReasonBelowThreshold || held.IntegrationID != gh.intg {
		t.Fatalf("below: info=%v held=%+v err=%v", info, held, err)
	}
	if gh.calls != 0 || len(repo.holds) != 0 || repo.reserved != 0 {
		t.Fatalf("below: calls %d holds %d reserved %d", gh.calls, len(repo.holds), repo.reserved)
	}

	p := ticketpolicy.Default()
	p.DailyCap = 1
	g, _, repo, f = policyFixture(t, vulnerability.SeverityHigh, &p)
	info, held, err = g.AutoCreateGitHub(context.Background(), gh, githubInput(f))
	if err != nil || held != nil || info == nil || gh.calls != 1 || repo.reserved != 1 {
		t.Fatalf("pass: info=%v held=%+v err=%v calls %d", info, held, err, gh.calls)
	}
	_, held, err = g.AutoCreateGitHub(context.Background(), gh, githubInput(f))
	if err != nil || held == nil || held.Reason != ticketpolicy.ReasonDailyCap || gh.calls != 1 {
		t.Fatalf("cap: held=%+v err=%v calls %d", held, err, gh.calls)
	}
}

// The GitHub workflow path follows the threshold and the create-from status
// together: a finding held for verification, then waiting for its status,
// gets its issue on the first run after both clear, inside the daily cap.
// Nothing is sent and no slot is reserved while it waits; a finding below the
// thresholds stays below_threshold whatever its status.
func TestAutoCreateGitHub_FollowsCreateFromStatus(t *testing.T) {
	g, _, repo, f := policyFixture(t, vulnerability.SeverityHigh, triagedPolicy(1))
	gh := &githubCreator{intg: shared.NewID()}
	ctx := context.Background()
	run := func(step, reason, detail string) {
		t.Helper()
		info, held, err := g.AutoCreateGitHub(ctx, gh, githubInput(f))
		if err != nil || info != nil || held == nil || held.Reason != reason || held.Detail != detail {
			t.Fatalf("%s: info=%v held=%+v err=%v, want %s/%s", step, info, held, err, reason, detail)
		}
		if gh.calls != 0 || repo.reserved != 0 || len(repo.holds) != 0 {
			t.Fatalf("%s: calls %d reserved %d stored holds %d, want none", step, gh.calls, repo.reserved, len(repo.holds))
		}
	}

	f.Hold(vulnerability.HoldReasons[0])
	run("held for verification", ticketpolicy.ReasonBelowThreshold, ticketpolicy.VerdictHeld)

	f.RestoreVerification(vulnerability.VerificationVerified, nil)
	run("verified, still new", ticketpolicy.ReasonWaitingStatus, "confirmed")

	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	info, held, err := g.AutoCreateGitHub(ctx, gh, githubInput(f))
	if err != nil || held != nil || info == nil || gh.calls != 1 || repo.reserved != 1 {
		t.Fatalf("confirmed: info=%v held=%+v err=%v calls %d reserved %d", info, held, err, gh.calls, repo.reserved)
	}
	if _, held, err = g.AutoCreateGitHub(ctx, gh, githubInput(f)); err != nil || held == nil || held.Reason != ticketpolicy.ReasonDailyCap || gh.calls != 1 {
		t.Fatalf("over the cap: held=%+v err=%v calls %d", held, err, gh.calls)
	}

	g, _, repo, f = policyFixture(t, vulnerability.SeverityLow, triagedPolicy(1))
	gh = &githubCreator{intg: shared.NewID()}
	run("low at new", ticketpolicy.ReasonBelowThreshold, ticketpolicy.ReasonBelowThreshold)
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	run("low at confirmed", ticketpolicy.ReasonBelowThreshold, ticketpolicy.ReasonBelowThreshold)
}

// The policy can be read and saved for a Jira integration or a GitHub
// connection of the tenant; another provider or another tenant's
// integration answers not found.
func TestPolicy_JiraOrGitHubOfTheTenant(t *testing.T) {
	tenant, other := shared.NewID(), shared.NewID()
	jiraI := integration.NewIntegration(shared.NewID(), tenant, "j", integration.CategoryTicketing, integration.ProviderJira, integration.AuthTypeToken)
	gh := integration.NewIntegration(shared.NewID(), tenant, "g", integration.CategorySCM, integration.ProviderGitHub, integration.AuthTypeToken)
	gl := integration.NewIntegration(shared.NewID(), tenant, "l", integration.CategorySCM, integration.ProviderGitLab, integration.AuthTypeToken)
	foreign := integration.NewIntegration(shared.NewID(), other, "f", integration.CategorySCM, integration.ProviderGitHub, integration.AuthTypeToken)
	g := NewPolicyGate(nil, newMemPolicyRepo(nil), &memIntegrations{rows: []*integration.Integration{jiraI, gh, gl, foreign}}, logger.NewNop())
	ctx := context.Background()
	for _, ok := range []*integration.Integration{jiraI, gh} {
		if _, _, err := g.Policy(ctx, tenant, ok.ID()); err != nil {
			t.Errorf("%s: %v", ok.Provider(), err)
		}
	}
	for _, refused := range []shared.ID{gl.ID(), foreign.ID()} {
		if _, _, err := g.Policy(ctx, tenant, refused); !errors.Is(err, ErrNotTicketingIntegration) {
			t.Errorf("%s: err %v, want not found", refused, err)
		}
		if _, _, err := g.SavePolicy(ctx, tenant, refused, ticketpolicy.Default(), nil); !errors.Is(err, ErrNotTicketingIntegration) {
			t.Errorf("save %s: err %v, want not found", refused, err)
		}
	}
}

func triagedPolicy(dailyCap int) *ticketpolicy.Policy {
	p := ticketpolicy.Default()
	p.CreateFromStatus = vulnerability.FindingStatusConfirmed
	p.DailyCap = dailyCap
	return &p
}

// Create from Confirmed: a New finding that passes the thresholds waits
// (waiting_status, not below_threshold) and nothing reaches the tracker.
// Once it is confirmed the status release creates it, and a second release
// creates nothing more.
func TestCreateFromStatus_WaitsThenCreatesOnce(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, triagedPolicy(10))
	repo.finding = f
	info, held, err := g.AutoCreate(context.Background(), autoInput(f))
	if err != nil || info != nil || held == nil || held.Reason != ticketpolicy.ReasonWaitingStatus || held.Detail != "confirmed" {
		t.Fatalf("got info=%v held=%+v err=%v", info, held, err)
	}
	if client.calls != 0 || repo.reserved != 0 {
		t.Fatalf("calls %d reserved %d, want 0", client.calls, repo.reserved)
	}
	// Still New: the status release keeps it waiting.
	if n, err := g.ReleaseWaiting(context.Background(), f.TenantID(), []shared.ID{f.ID()}); err != nil || n != 0 || client.calls != 0 {
		t.Fatalf("release at new: n=%d err=%v calls=%d", n, err, client.calls)
	}
	if h := repo.holds[f.ID()]; h.Reason != ticketpolicy.ReasonWaitingStatus {
		t.Fatalf("hold %+v", h)
	}
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	n, err := g.ReleaseWaiting(context.Background(), f.TenantID(), []shared.ID{f.ID()})
	if err != nil || n != 1 || client.calls != 1 || repo.reserved != 1 {
		t.Fatalf("release at confirmed: n=%d err=%v calls=%d reserved=%d", n, err, client.calls, repo.reserved)
	}
	if _, ok := repo.holds[f.ID()]; ok {
		t.Fatal("hold kept after the create")
	}
	if n, _ := g.ReleaseWaiting(context.Background(), f.TenantID(), []shared.ID{f.ID()}); n != 0 || client.calls != 1 {
		t.Fatalf("second release created again: n=%d calls=%d", n, client.calls)
	}
}

// The daily cap still applies when the status is reached: the finding moves
// from waiting_status to daily_cap and nothing is sent.
func TestCreateFromStatus_CapRespected(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityCritical, triagedPolicy(1))
	repo.finding = f
	if _, held, err := g.AutoCreate(context.Background(), autoInput(f)); err != nil || held == nil || held.Reason != ticketpolicy.ReasonWaitingStatus {
		t.Fatalf("held=%+v err=%v", held, err)
	}
	repo.reserved = 1 // today's one slot went to another finding
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	if n, err := g.ReleaseWaiting(context.Background(), f.TenantID(), []shared.ID{f.ID()}); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if h := repo.holds[f.ID()]; h.Reason != ticketpolicy.ReasonDailyCap || client.calls != 0 {
		t.Fatalf("hold %+v calls %d", h, client.calls)
	}
}

// A tenant with the integrations module off gets no create from a status
// change either.
func TestCreateFromStatus_ModuleDisabled(t *testing.T) {
	g, client, repo, f := policyFixture(t, vulnerability.SeverityHigh, triagedPolicy(0))
	repo.finding = f
	if _, _, err := g.AutoCreate(context.Background(), autoInput(f)); err != nil {
		t.Fatal(err)
	}
	g.SetModuleChecker(disabledModules{f.TenantID().String(): true})
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := g.ReleaseWaiting(context.Background(), f.TenantID(), []shared.ID{f.ID()}); n != 0 || client.calls != 0 {
		t.Fatalf("n=%d calls=%d", n, client.calls)
	}
}

// A person may still create the issue at any status, without the below-
// threshold confirmation: waiting for a status is not "below the policy".
func TestCreateFromStatus_ManualCreateAtNew(t *testing.T) {
	g, client, _, f := policyFixture(t, vulnerability.SeverityHigh, triagedPolicy(0))
	info, below, err := g.ManualCreate(context.Background(), autoInput(f), false)
	if err != nil || info == nil || below != nil || client.calls != 1 {
		t.Fatalf("info=%v below=%v err=%v calls=%d", info, below, err, client.calls)
	}
}

// On the status change the prompt release, the release job and a workflow on
// finding_status_changed can all reach the finding at once; the tracker
// gets exactly one issue.
func TestCreateFromStatus_ConcurrentPathsFileOnce(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "nuclei", vulnerability.SeverityHigh, "finding")
	if err != nil {
		t.Fatal(err)
	}
	client := &slowSite{siteClient: &siteClient{intg: shared.NewID(), site: "https://a.atlassian.net"}}
	s := newSync(&persistingFindingRepo{stubFindingRepo: &stubFindingRepo{finding: f}}, client)
	m := DefaultMappingConfig()
	m.DefaultProjectKey = "SEC"
	s.SetMappingResolver(stubMappingResolver{mapping: m})
	repo := newMemPolicyRepo(triagedPolicy(10))
	repo.finding = f
	g := NewPolicyGate(s, repo, nil, logger.NewNop())
	if _, held, err := g.AutoCreate(context.Background(), autoInput(f)); err != nil || held == nil {
		t.Fatalf("held=%+v err=%v", held, err)
	}
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	cand := ticketpolicy.Candidate{
		Hold:    ticketpolicy.Hold{TenantID: f.TenantID(), IntegrationID: client.intg, FindingID: f.ID(), Reason: ticketpolicy.ReasonWaitingStatus},
		Signals: ticketpolicy.SignalsOf(f), Policy: *triagedPolicy(10),
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		if _, err := g.ReleaseWaiting(context.Background(), f.TenantID(), []shared.ID{f.ID()}); err != nil {
			t.Errorf("status release: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := g.releaseOne(context.Background(), cand); err != nil {
			t.Errorf("release job: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, _, err := g.AutoCreate(context.Background(), autoInput(f)); err != nil {
			t.Errorf("auto create: %v", err)
		}
	}()
	wg.Wait()
	if got := atomic.LoadInt32(&client.creates); got != 1 {
		t.Fatalf("tracker creates = %d, want exactly 1", got)
	}
}
