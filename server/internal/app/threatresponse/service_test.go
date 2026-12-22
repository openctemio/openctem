package threatresponse

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// --- fakes -----------------------------------------------------------------

type fakeAlerts struct {
	d *threatalert.Detail
}

func (f *fakeAlerts) Get(_ context.Context, tenantID shared.ID, _ *shared.DataScope, id shared.ID) (*threatalert.Detail, error) {
	if f.d == nil || f.d.Alert.TenantID != tenantID || f.d.Alert.ID != id {
		return nil, threatalert.ErrNotFound
	}
	return f.d, nil
}

type fakeStore struct {
	mu        sync.Mutex
	responses map[shared.ID]*threatalert.Response
	facts     map[shared.ID]threatalert.ResponseFinding
	asked     []shared.ID
	unclaimed []shared.ID
	live      []threatalert.ResponseTask
	joinedAt  map[shared.ID]bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{responses: map[shared.ID]*threatalert.Response{}, facts: map[shared.ID]threatalert.ResponseFinding{}, joinedAt: map[shared.ID]bool{}}
}

func (s *fakeStore) GetResponse(_ context.Context, _, alertID shared.ID) (*threatalert.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.responses[alertID]
	if !ok {
		return nil, threatalert.ErrResponseNotFound
	}
	c := *r
	return &c, nil
}

func (s *fakeStore) ClaimResponse(_ context.Context, tenantID, alertID shared.ID, actor *shared.ID, staleBefore time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.responses[alertID]; ok {
		if r.State == threatalert.ResponseStarting && !r.CreatedAt.Before(staleBefore) {
			return false, nil
		}
		if r.Live() {
			return false, nil
		}
	}
	s.responses[alertID] = &threatalert.Response{TenantID: tenantID, AlertID: alertID, State: threatalert.ResponseStarting, CreatedBy: actor, CreatedAt: time.Now()}
	return true, nil
}

func (s *fakeStore) CompleteResponse(_ context.Context, r threatalert.Response) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.responses[r.AlertID]
	if !ok || cur.State != threatalert.ResponseStarting {
		return errors.New("claim lost")
	}
	r.State, r.CreatedAt = threatalert.ResponseDone, cur.CreatedAt
	s.responses[r.AlertID] = &r
	return nil
}

func (s *fakeStore) ReleaseResponse(_ context.Context, _, alertID shared.ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.responses[alertID]; ok && r.State == threatalert.ResponseStarting {
		delete(s.responses, alertID)
	}
	return nil
}

func (s *fakeStore) ResponseFindings(_ context.Context, _ shared.ID, _ *shared.DataScope, ids []shared.ID) ([]threatalert.ResponseFinding, error) {
	s.asked = append(s.asked, ids...)
	out := make([]threatalert.ResponseFinding, 0, len(ids))
	for _, id := range ids {
		if f, ok := s.facts[id]; ok {
			out = append(out, f)
		}
	}
	return out, nil
}

func (s *fakeStore) DueAutoJoins(context.Context, int) ([]threatalert.Response, error) {
	var out []threatalert.Response
	for _, r := range s.responses {
		if r.AutoJoin && r.State == threatalert.ResponseDone {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (s *fakeStore) MarkJoined(_ context.Context, _, alertID shared.ID, _ time.Time) error {
	s.joinedAt[alertID] = true
	return nil
}

func (s *fakeStore) UnclaimedAlertFindings(context.Context, shared.ID, shared.ID, int) ([]shared.ID, error) {
	return s.unclaimed, nil
}

func (s *fakeStore) LiveResponseTasks(context.Context, shared.ID, shared.ID) ([]threatalert.ResponseTask, error) {
	return s.live, nil
}

type fakeTasks struct {
	inputs  []remediationapp.CreateTaskInput
	failFor map[string]error // task title -> error
}

func (f *fakeTasks) CreateTask(_ context.Context, in remediationapp.CreateTaskInput, _ auditapp.AuditContext) (*remediationdom.Task, error) {
	if err := f.failFor[in.Title]; err != nil {
		return nil, err
	}
	f.inputs = append(f.inputs, in)
	action := shared.NewID()
	if in.ActionID != nil {
		action = *in.ActionID
	}
	return &remediationdom.Task{ID: shared.NewID(), TenantID: in.TenantID, ActionID: action, Title: in.Title, CampaignID: in.CampaignID}, nil
}

type fakeCampaigns struct {
	created []exposure.CreateRemediationCampaignInput
	status  []string
	deleted []string
	ids     map[string]*remediationdom.Campaign
}

func (f *fakeCampaigns) CreateCampaign(_ context.Context, in exposure.CreateRemediationCampaignInput, _ auditapp.AuditContext) (*exposure.CampaignView, error) {
	tid, _ := shared.IDFromString(in.TenantID)
	c, err := remediationdom.NewCampaign(tid, in.Name, remediationdom.CampaignPriority(in.Priority))
	if err != nil {
		return nil, err
	}
	f.created = append(f.created, in)
	if f.ids == nil {
		f.ids = map[string]*remediationdom.Campaign{}
	}
	f.ids[c.ID().String()] = c
	return &exposure.CampaignView{Campaign: c}, nil
}

func (f *fakeCampaigns) UpdateCampaignStatus(_ context.Context, _, id, status string, _ *int, _ auditapp.AuditContext) (*exposure.CampaignView, error) {
	f.status = append(f.status, id+"="+status)
	return &exposure.CampaignView{Campaign: f.ids[id]}, nil
}

func (f *fakeCampaigns) GetCampaign(_ context.Context, _, id string) (*exposure.CampaignView, error) {
	c, ok := f.ids[id]
	if !ok {
		return nil, remediationdom.ErrCampaignNotFound
	}
	return &exposure.CampaignView{Campaign: c}, nil
}

func (f *fakeCampaigns) DeleteCampaign(_ context.Context, _, id string, _ auditapp.AuditContext) error {
	f.deleted = append(f.deleted, id)
	return nil
}

type fakeJoiner struct{ calls map[shared.ID][]shared.ID }

func (j *fakeJoiner) JoinResponseTask(_ context.Context, _, _, taskID shared.ID, ids []shared.ID) (int, error) {
	if j.calls == nil {
		j.calls = map[shared.ID][]shared.ID{}
	}
	j.calls[taskID] = append(j.calls[taskID], ids...)
	return len(ids), nil
}

type fakeModules map[string]bool // module -> off

func (m fakeModules) TenantDisabledModules(context.Context, string) map[string]bool { return m }

type fakeAudit struct{ events []auditapp.AuditEvent }

func (a *fakeAudit) LogEvent(_ context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	a.events = append(a.events, e)
	return nil
}

// --- fixture ---------------------------------------------------------------

type fixture struct {
	t         *testing.T
	tenant    shared.ID
	alert     *threatalert.Detail
	store     *fakeStore
	tasks     *fakeTasks
	campaigns *fakeCampaigns
	audit     *fakeAudit
	svc       *Service
	now       time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	tenant := shared.NewID()
	f := &fixture{t: t, tenant: tenant, store: newFakeStore(), tasks: &fakeTasks{}, campaigns: &fakeCampaigns{}, audit: &fakeAudit{},
		now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f.alert = &threatalert.Detail{Alert: threatalert.Alert{ID: shared.NewID(), TenantID: tenant, VulnID: "CVE-2026-1234", InKEV: true}}
	f.svc = NewService(&fakeAlerts{d: f.alert}, f.store, f.tasks, f.campaigns, logger.NewNop())
	f.svc.SetAuditLogger(f.audit)
	f.svc.now = func() time.Time { return f.now }
	return f
}

type owner struct {
	group, user *shared.ID
	name        string
}

func groupOwner(name string) owner {
	id := shared.NewID()
	return owner{group: &id, name: name}
}

// finding adds an affected asset with an open finding of this owner.
func (f *fixture) finding(o owner, priority string, sla *time.Time) shared.ID {
	id, asset := shared.NewID(), shared.NewID()
	f.alert.Assets = append(f.alert.Assets, threatalert.AssetView{Asset: threatalert.Asset{AssetID: asset, Name: "host-" + id.String()[:6], FindingID: &id}})
	rf := threatalert.ResponseFinding{FindingID: id, AssetID: &asset, Status: "confirmed", PriorityClass: priority, SLADeadline: sla}
	if o.group != nil {
		rf.OwnerGroupID, rf.OwnerGroupName = o.group, o.name
	}
	if o.user != nil {
		rf.OwnerUserID, rf.OwnerUserName = o.user, o.name
	}
	f.store.facts[id] = rf
	return id
}

// taken adds an affected asset whose finding another task holds.
func (f *fixture) taken() (shared.ID, shared.ID) {
	id, asset, task := shared.NewID(), shared.NewID(), shared.NewID()
	f.alert.Assets = append(f.alert.Assets, threatalert.AssetView{Asset: threatalert.Asset{AssetID: asset, Name: "taken", FindingID: &id}, TaskID: &task})
	return id, task
}

func (f *fixture) start(scope *shared.DataScope, due string) (*Result, error) {
	return f.svc.Start(context.Background(), StartInput{TenantID: f.tenant, Scope: scope, AlertID: f.alert.Alert.ID, ActorID: shared.NewID(), DueDate: due},
		auditapp.AuditContext{})
}

// --- tests -----------------------------------------------------------------

func TestStart_TwoTeamsMakeACampaignWithOneTaskPerTeam(t *testing.T) {
	f := newFixture(t)
	a, b := groupOwner("Payments"), groupOwner("Web")
	f.finding(a, "P2", nil)
	f.finding(a, "P2", nil)
	f.finding(b, "P1", nil)

	res, err := f.start(nil, "2026-12-10")
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != threatalert.ResponseModeCampaign || res.CampaignID == nil || len(f.campaigns.created) != 1 {
		t.Fatalf("want one campaign, got %+v", res)
	}
	c := f.campaigns.created[0]
	if c.DueDate != "2026-12-10" || c.Name != "CVE-2026-1234 response" || c.Priority != "critical" {
		t.Fatalf("campaign input = %+v", c)
	}
	if len(f.campaigns.status) != 1 || !strings.HasSuffix(f.campaigns.status[0], "=active") {
		t.Fatalf("campaign not activated: %v", f.campaigns.status)
	}
	if len(f.tasks.inputs) != 2 {
		t.Fatalf("tasks = %d, want 2", len(f.tasks.inputs))
	}
	first, second := f.tasks.inputs[0], f.tasks.inputs[1]
	if first.Title != "CVE-2026-1234: Payments" || len(first.FindingIDs) != 2 || *first.AssigneeGroupID != *a.group {
		t.Fatalf("first task = %+v", first)
	}
	if second.Title != "CVE-2026-1234: Web" || *second.AssigneeGroupID != *b.group {
		t.Fatalf("second task = %+v", second)
	}
	for _, in := range f.tasks.inputs {
		if in.CampaignID == nil || *in.CampaignID != *res.CampaignID {
			t.Fatal("a task is not in the campaign")
		}
		if in.Deadline != nil {
			t.Fatal("a campaign task got its own deadline; the campaign's due date caps it")
		}
		if !in.Conflicts.Skip || !in.ConfirmOwnerAccess {
			t.Fatalf("conflicts/owner confirmation not set: %+v", in)
		}
	}
	if first.ActionID != nil || second.ActionID == nil {
		t.Fatal("the tasks do not share the first task's action")
	}
	r := f.store.responses[f.alert.Alert.ID]
	if r.State != threatalert.ResponseDone || r.Mode != threatalert.ResponseModeCampaign || r.CampaignID == nil || r.ActionID == nil || !r.AutoJoin {
		t.Fatalf("response = %+v", r)
	}
	if len(f.audit.events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(f.audit.events))
	}
}

func TestStart_OneTeamMakesOneTaskAndNoCampaign(t *testing.T) {
	f := newFixture(t)
	a := groupOwner("Payments")
	f.finding(a, "P1", nil)
	f.finding(a, "P2", nil)

	res, err := f.start(nil, "2026-12-10")
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != threatalert.ResponseModeTask || res.CampaignID != nil || len(f.campaigns.created) != 0 {
		t.Fatalf("one team must not make a campaign: %+v", res)
	}
	if len(f.tasks.inputs) != 1 || f.tasks.inputs[0].CampaignID != nil {
		t.Fatalf("tasks = %+v", f.tasks.inputs)
	}
	d := f.tasks.inputs[0].Deadline
	if d == nil || d.Format(time.DateOnly) != "2026-12-10" {
		t.Fatalf("the single task takes the due date as its deadline, got %v", d)
	}
	if r := f.store.responses[f.alert.Alert.ID]; r.Mode != threatalert.ResponseModeTask || r.FirstTaskID == nil {
		t.Fatalf("response = %+v", r)
	}
}

func TestStart_P0WithOneTeamStillMakesACampaign(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P0", nil)
	res, err := f.start(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != threatalert.ResponseModeCampaign || len(f.campaigns.created) != 1 {
		t.Fatalf("P0 must make a campaign: %+v", res)
	}
}

func TestPreview_FindingsWithoutOwnerGoToANoOwnerTaskListedLast(t *testing.T) {
	f := newFixture(t)
	f.finding(owner{}, "P2", nil)
	f.finding(owner{}, "P2", nil)
	user := shared.NewID()
	f.finding(owner{user: &user, name: "Ana"}, "P2", nil)

	p, err := f.svc.Preview(context.Background(), f.tenant, nil, f.alert.Alert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != threatalert.ResponseModeCampaign || len(p.Tasks) != 2 {
		t.Fatalf("plan = %+v", p)
	}
	if p.Tasks[0].OwnerKind != OwnerUser || p.Tasks[0].OwnerName != "Ana" {
		t.Fatalf("first planned task = %+v", p.Tasks[0])
	}
	last := p.Tasks[1]
	if last.OwnerKind != OwnerNone || last.Findings != 2 || last.Title != "CVE-2026-1234: No owner" || last.OwnerID != nil {
		t.Fatalf("no-owner task = %+v", last)
	}
	if !p.AutoJoin {
		t.Fatal("an unrestricted caller gets auto-join")
	}
}

func TestStart_SecondStartShowsTheExistingResponse(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	f.finding(groupOwner("Web"), "P2", nil)
	first, err := f.start(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.start(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if !again.AlreadyExisted || again.Existing == nil || *again.Existing.CampaignID != *first.CampaignID {
		t.Fatalf("second start = %+v", again)
	}
	if again.Existing.CampaignName != "CVE-2026-1234 response" {
		t.Fatalf("existing campaign name = %q", again.Existing.CampaignName)
	}
	if len(f.campaigns.created) != 1 || len(f.tasks.inputs) != 2 {
		t.Fatalf("a second start created more: campaigns=%d tasks=%d", len(f.campaigns.created), len(f.tasks.inputs))
	}
	p, err := f.svc.Preview(context.Background(), f.tenant, nil, f.alert.Alert.ID)
	if err != nil || p.Existing == nil || len(p.Tasks) != 0 {
		t.Fatalf("preview after start = %+v %v", p, err)
	}
}

func TestStart_WhileAnotherStartHoldsTheClaim(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	f.store.responses[f.alert.Alert.ID] = &threatalert.Response{TenantID: f.tenant, AlertID: f.alert.Alert.ID, State: threatalert.ResponseStarting, CreatedAt: time.Now()}
	if _, err := f.start(nil, ""); !errors.Is(err, threatalert.ErrResponseStarting) {
		t.Fatalf("err = %v, want ErrResponseStarting", err)
	}
	if len(f.tasks.inputs) != 0 {
		t.Fatal("tasks created while another start holds the alert")
	}
}

func TestStart_FindingsInAnotherTaskAreSkippedAndShown(t *testing.T) {
	f := newFixture(t)
	free := f.finding(groupOwner("Payments"), "P2", nil)
	takenID, takenTask := f.taken()

	p, err := f.svc.Preview(context.Background(), f.tenant, nil, f.alert.Alert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Skipped) != 1 || p.Skipped[0].FindingID != takenID || *p.Skipped[0].TaskID != takenTask {
		t.Fatalf("skipped = %+v", p.Skipped)
	}
	res, err := f.start(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 {
		t.Fatalf("result skipped = %+v", res.Skipped)
	}
	for _, in := range f.tasks.inputs {
		for _, id := range in.FindingIDs {
			if id == takenID {
				t.Fatal("a finding of another task joined a response task")
			}
		}
	}
	if len(f.tasks.inputs) != 1 || f.tasks.inputs[0].FindingIDs[0] != free {
		t.Fatalf("tasks = %+v", f.tasks.inputs)
	}
	for _, id := range f.store.asked {
		if id == takenID {
			t.Fatal("the planner read a finding another task holds")
		}
	}
}

func TestStart_NothingFreeReleasesTheClaim(t *testing.T) {
	f := newFixture(t)
	f.taken()
	if _, err := f.start(nil, ""); !errors.Is(err, threatalert.ErrResponseNothingToPlan) {
		t.Fatalf("err = %v", err)
	}
	if _, ok := f.store.responses[f.alert.Alert.ID]; ok {
		t.Fatal("the claim stayed after a start that made nothing")
	}
}

func TestStart_AFailedTaskKeepsTheOthers_AllFailedRemovesTheCampaign(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	f.finding(groupOwner("Web"), "P2", nil)
	f.tasks.failFor = map[string]error{"CVE-2026-1234: Web": fmt.Errorf("%w: the group must be a group of this organization", shared.ErrValidation)}
	res, err := f.start(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tasks) != 1 || len(res.Failed) != 1 || res.Failed[0].OwnerName != "Web" {
		t.Fatalf("result = %+v", res)
	}

	g := newFixture(t)
	g.finding(groupOwner("Payments"), "P2", nil)
	g.finding(groupOwner("Web"), "P2", nil)
	boom := fmt.Errorf("%w: nope", shared.ErrValidation)
	g.tasks.failFor = map[string]error{"CVE-2026-1234: Web": boom, "CVE-2026-1234: Payments": boom}
	if _, err := g.start(nil, ""); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if len(g.campaigns.deleted) != 1 {
		t.Fatal("the empty campaign was not removed")
	}
	if _, ok := g.store.responses[g.alert.Alert.ID]; ok {
		t.Fatal("the claim stayed after a start that made nothing")
	}
}

func TestStart_RestrictedCallerGetsNoAutoJoin(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	scope := &shared.DataScope{TenantID: f.tenant}
	res, err := f.start(scope, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.AutoJoin || f.store.responses[f.alert.Alert.ID].AutoJoin {
		t.Fatal("a restricted caller turned on auto-join")
	}
}

func TestStart_DueDateRules(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	if _, err := f.start(nil, "2026-11-30"); !errors.Is(err, threatalert.ErrResponseDueInPast) {
		t.Fatalf("past due: err = %v", err)
	}
	if _, err := f.start(nil, "next week"); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("bad due: err = %v", err)
	}
	// The default due date is the earliest finding deadline.
	g := newFixture(t)
	sla := g.now.Add(72 * time.Hour)
	g.finding(groupOwner("Payments"), "P2", &sla)
	p, err := g.svc.Preview(context.Background(), g.tenant, nil, g.alert.Alert.ID)
	if err != nil || p.DueDate != "2026-12-04" {
		t.Fatalf("default due = %q %v", p.DueDate, err)
	}
	// None: 14 days for a known exploited vulnerability.
	h := newFixture(t)
	h.finding(groupOwner("Payments"), "P2", nil)
	if p, _ := h.svc.Preview(context.Background(), h.tenant, nil, h.alert.Alert.ID); p.DueDate != "2026-12-15" {
		t.Fatalf("KEV default due = %q", p.DueDate)
	}
}

func TestPreview_AnotherOrganizationsAlertIsNotFound(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	if _, err := f.svc.Preview(context.Background(), shared.NewID(), nil, f.alert.Alert.ID); !errors.Is(err, threatalert.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.svc.Start(context.Background(), StartInput{TenantID: shared.NewID(), AlertID: f.alert.Alert.ID, ActorID: shared.NewID()}, auditapp.AuditContext{}); !errors.Is(err, threatalert.ErrNotFound) {
		t.Fatalf("start err = %v", err)
	}
	if len(f.store.responses) != 0 {
		t.Fatal("a response was claimed for another organization's alert")
	}
}

func TestPreview_RemediationOff(t *testing.T) {
	f := newFixture(t)
	f.svc.SetModuleGuard(fakeModules{moduledom.ModuleRemediation: true})
	if _, err := f.svc.Preview(context.Background(), f.tenant, nil, f.alert.Alert.ID); !errors.Is(err, ErrRemediationOff) {
		t.Fatalf("err = %v", err)
	}
}

func TestAutoJoin_LaterMatchesJoinTheirOwnersTask_NewOwnerGetsACampaignTask(t *testing.T) {
	f := newFixture(t)
	a, b := groupOwner("Payments"), groupOwner("Web")
	f.finding(a, "P2", nil)
	f.finding(b, "P2", nil)
	if _, err := f.start(nil, ""); err != nil {
		t.Fatal(err)
	}
	r := f.store.responses[f.alert.Alert.ID]
	aTask := shared.NewID()
	f.store.live = []threatalert.ResponseTask{{ID: aTask, AssigneeGroupID: a.group, CampaignID: r.CampaignID}}
	newA := f.finding(a, "P2", nil)
	newC := f.finding(groupOwner("Ops"), "P2", nil)
	f.store.unclaimed = []shared.ID{newA, newC}
	j := &fakeJoiner{}
	f.svc.SetJoiner(j)
	before := len(f.tasks.inputs)

	n, err := f.svc.AutoJoin(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("joined = %d %v", n, err)
	}
	if got := j.calls[aTask]; len(got) != 1 || got[0] != newA {
		t.Fatalf("owner A's task got %v", got)
	}
	if len(f.tasks.inputs) != before+1 {
		t.Fatal("the new owner got no task")
	}
	in := f.tasks.inputs[len(f.tasks.inputs)-1]
	if in.CampaignID == nil || *in.CampaignID != *r.CampaignID || in.ActionID == nil || *in.ActionID != *r.ActionID {
		t.Fatalf("new owner task = %+v", in)
	}
	if in.CanExtendOwnerAccess || in.ConfirmOwnerAccess || in.ActorID != nil {
		t.Fatal("the platform extended owner access or acted as a person")
	}
	if !f.store.joinedAt[f.alert.Alert.ID] {
		t.Fatal("the pass was not recorded")
	}
}

func TestAutoJoin_SkipsTenantWithRemediationOff(t *testing.T) {
	f := newFixture(t)
	f.finding(groupOwner("Payments"), "P2", nil)
	if _, err := f.start(nil, ""); err != nil {
		t.Fatal(err)
	}
	f.store.unclaimed = []shared.ID{f.finding(groupOwner("Payments"), "P2", nil)}
	j := &fakeJoiner{}
	f.svc.SetJoiner(j)
	f.svc.SetModuleGuard(fakeModules{moduledom.ModuleRemediation: true})
	before := len(f.tasks.inputs)
	n, err := f.svc.AutoJoin(context.Background())
	if err != nil || n != 0 || len(j.calls) != 0 || len(f.tasks.inputs) != before {
		t.Fatalf("a tenant with remediation off was touched: n=%d err=%v", n, err)
	}
	// The pass still moves on (the tenant does not starve the others).
	if !f.store.joinedAt[f.alert.Alert.ID] {
		t.Fatal("the skipped response was not marked visited")
	}
}
