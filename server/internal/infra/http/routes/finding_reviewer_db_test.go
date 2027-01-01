package routes

// The reviewer of a finding (docs/specs/reviewer-and-fixer.md R1 to R7, R12 to
// R17): who may take and give the place, who may have it, that it opens
// nothing, that a first decision fills it, and who decided last.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	rvRead   = string(permission.FindingsRead)
	rvVerify = string(permission.FindingsVerify)
	rvAssign = string(permission.FindingsAssign)
	rvStatus = string(permission.FindingsStatus)
	rvBulk   = string(permission.FindingsBulkUpdate)
)

type rvHarness struct {
	*gsHarness
	perms map[shared.ID][]string
}

type rvPeople struct {
	Reviewer *struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Able  bool   `json:"able"`
		SetBy *struct {
			ID string `json:"id"`
		} `json:"set_by"`
	} `json:"reviewer"`
	ReviewerAI *struct {
		ID string `json:"id"`
	} `json:"reviewer_ai"`
	TriagedBy *struct {
		ID string `json:"id"`
	} `json:"triaged_by"`
	TriageDecision string `json:"triage_decision"`
}

func (p rvPeople) who() string {
	if p.Reviewer == nil {
		return ""
	}
	return p.Reviewer.ID
}

func newReviewerHarness(t *testing.T) *rvHarness {
	t.Helper()
	h := &rvHarness{gsHarness: newBulkByFilterHarness(t), perms: map[shared.ID][]string{}}
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	h.vuln.SetApprovalRepository(postgres.NewFindingApprovalRepository(db))
	h.vuln.SetActivityService(activity.NewFindingActivityService(postgres.NewFindingActivityRepository(db), postgres.NewFindingRepository(db), log))
	h.vuln.SetUserNotificationService(integration.NewNotificationService(postgres.NewNotificationRepository(db), nil, log))
	h.vuln.SetMemberSearcher(postgres.NewTenantRepository(db))
	h.actions.SetStatusEffects(h.vuln)
	return h
}

// member is a person of the organization who sees A1 and holds perms, in the
// database and in their requests.
func (h *rvHarness) member(name string, perms ...string) shared.ID {
	h.t.Helper()
	id, role, tid := shared.NewID(), shared.NewID(), h.tenant.String()
	perms = append(perms, rvRead)
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, id.String(), id.String()+"@rv.test", name)
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String())
	})
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, id.String(), tid)
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ($1, $2, $3, 'Reviewer test', 30)`, role.String(), tid, "rv-"+role.String())
	for _, p := range perms {
		h.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, role.String(), p)
	}
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, id.String(), tid, role.String())
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		id.String(), tid, h.assetA.String())
	h.perms[id] = perms
	return id
}

func (h *rvHarness) losesA(id shared.ID) {
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, id.String(), h.assetA.String())
}

func (h *rvHarness) as(who shared.ID, method, path string, body any) (int, string) {
	h.t.Helper()
	return h.doPerms(who, h.perms[who], method, "/api/v1/findings/"+path, body)
}

func (h *rvHarness) give(who, f, to shared.ID, replace bool) (int, string) {
	h.t.Helper()
	return h.as(who, http.MethodPut, f.String()+"/reviewer", map[string]any{"user_id": to.String(), "replace": replace})
}

func (h *rvHarness) free(who, f shared.ID) int {
	h.t.Helper()
	code, _ := h.as(who, http.MethodDelete, f.String()+"/reviewer", nil)
	return code
}

// people is the finding as the owner reads it.
func (h *rvHarness) people(f shared.ID) (p rvPeople) {
	h.t.Helper()
	code, raw := h.do(h.owner, true, http.MethodGet, "/api/v1/findings/"+f.String(), nil)
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &p) != nil {
		h.t.Fatalf("GET finding = %d %.300s", code, raw)
	}
	return p
}

func (h *rvHarness) wantReviewer(what string, f, want shared.ID) {
	h.t.Helper()
	id := want.String()
	if want.IsZero() {
		id = ""
	}
	if got := h.people(f).who(); got != id {
		h.t.Errorf("%s: reviewer %q, want %q", what, got, id)
	}
}

func (h *rvHarness) list(who shared.ID, query string) []string {
	h.t.Helper()
	code, raw := h.as(who, http.MethodGet, "?per_page=100&"+query, nil)
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &out) != nil {
		h.t.Fatalf("GET /findings?%s = %d %.300s", query, code, raw)
	}
	ids := []string{}
	for _, d := range out.Data {
		ids = append(ids, d.ID)
	}
	return ids
}

func (h *rvHarness) entries(f shared.ID, kind string) int {
	return h.count(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = $2`, f.String(), kind)
}

func (h *rvHarness) audits(f shared.ID, action string) int {
	return h.count(`SELECT COUNT(*) FROM audit_logs WHERE resource_id = $1 AND action = $2`, f.String(), action)
}

func (h *rvHarness) notices(who shared.ID) int {
	return h.count(`SELECT COUNT(*) FROM notifications WHERE audience_id = $1 AND notification_type = 'finding_assigned'`, who.String())
}

func (h *rvHarness) ctxOf(who shared.ID) context.Context {
	ctx := context.WithValue(context.Background(), middleware.UserIDKey, who.String())
	ctx = context.WithValue(ctx, middleware.TenantIDKey, h.tenant.String())
	return context.WithValue(ctx, middleware.PermissionsKey, h.perms[who])
}

func onlyCode(code int, _ string) int { return code }

// Scenarios 2, 3 and 4.
func TestReviewer_TakeGiveAndLetGo_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, bob := h.member("Ann", rvVerify), h.member("Bob", rvVerify)
	lead, fixLead := h.member("Lead", rvVerify, rvAssign), h.member("Fix lead", rvAssign)
	f := h.addFindingOnA("new", "rv")
	h.wantReviewer("untouched", f, shared.ID{})

	if code, raw := h.give(ann, f, ann, false); code != http.StatusOK {
		t.Fatalf("take = %d %s", code, raw)
	}
	p := h.people(f)
	if p.who() != ann.String() || p.Reviewer.Name != "Ann" || !p.Reviewer.Able || p.Reviewer.SetBy == nil || p.Reviewer.SetBy.ID != ann.String() {
		t.Errorf("reviewer = %+v", p.Reviewer)
	}
	if h.entries(f, "reviewer_set") != 1 || h.audits(f, "finding.reviewer_set") != 1 || h.notices(ann) != 0 {
		t.Error("taking: one timeline entry, one audit entry and no notice")
	}
	if code, _ := h.give(ann, f, ann, false); code != http.StatusOK || h.entries(f, "reviewer_set") != 1 {
		t.Error("taking again changes nothing")
	}

	for name, replace := range map[string]bool{"without saying so": false, "without findings:assign": true} {
		if code, raw := h.give(bob, f, bob, replace); code != http.StatusConflict || !strings.Contains(raw, "REVIEWER_TAKEN") || !strings.Contains(raw, "Ann") {
			t.Errorf("take from somebody %s = %d %s", name, code, raw)
		}
	}
	if code, _ := h.give(ann, f, bob, false); code != http.StatusForbidden {
		t.Errorf("give without findings:assign = %d", code)
	}
	if code := h.free(bob, f); code != http.StatusForbidden {
		t.Errorf("free somebody else's place = %d", code)
	}
	for _, code := range []int{h.free(fixLead, f), onlyCode(h.give(fixLead, f, fixLead, true)), onlyCode(h.give(fixLead, f, bob, true))} {
		if code != http.StatusForbidden {
			t.Errorf("a fix lead without findings:verify = %d", code)
		}
	}
	h.wantReviewer("after the refusals", f, ann)

	if code, _ := h.give(lead, f, bob, false); code != http.StatusConflict {
		t.Errorf("a lead without replace = %d", code)
	}
	if code, raw := h.give(lead, f, bob, true); code != http.StatusOK {
		t.Fatalf("a lead with replace = %d %s", code, raw)
	}
	h.wantReviewer("given", f, bob)
	if n := h.notices(bob); n != 1 {
		t.Errorf("%d notices to the new reviewer, want 1", n)
	}
	// Letting go of one's own place needs no right at all.
	h.exec(`DELETE FROM user_roles WHERE user_id = $1`, bob.String())
	h.perms[bob] = []string{rvRead}
	if code := h.free(bob, f); code != http.StatusOK {
		t.Errorf("let go = %d", code)
	}
	h.wantReviewer("let go", f, shared.ID{})
	if h.entries(f, "reviewer_cleared") != 1 || h.audits(f, "finding.reviewer_cleared") != 1 {
		t.Error("letting go: one timeline entry and one audit entry")
	}
}

// Scenarios 5, 6 and 18.
func TestReviewer_WhoMayHaveIt_DB(t *testing.T) {
	h := newReviewerHarness(t)
	lead, ann := h.member("Lead", rvVerify, rvAssign), h.member("Ann", rvVerify)
	f := h.addFindingOnA("new", "rv")

	blind := h.member("Blind", rvVerify)
	h.losesA(blind)
	assignee := h.member("Assignee", rvVerify)
	h.losesA(assignee)
	h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f.String(), assignee.String())
	left := h.member("Left", rvVerify)
	h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, left.String())
	said := map[string]bool{}
	for name, who := range map[string]shared.ID{"cannot open it": blind, "opens it only as its assignee": assignee, "suspended": left,
		"may not verify": h.member("Reader"), "not a person here": shared.NewID()} {
		code, raw := h.give(lead, f, who, true)
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, code, raw)
		}
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal([]byte(raw), &e)
		said[e.Message] = true
	}
	if len(said) != 1 {
		t.Errorf("the refusals differ: %v", said)
	}
	code, raw := h.as(lead, http.MethodGet, f.String()+"/possible-reviewers", nil)
	if code != http.StatusOK || !strings.Contains(raw, ann.String()) || strings.Contains(raw, "@") {
		t.Errorf("possible reviewers = %d %s", code, raw)
	}
	for _, who := range []shared.ID{blind, assignee, left} {
		if strings.Contains(raw, who.String()) {
			t.Errorf("possible reviewers name %s", who)
		}
	}

	// The place opens nothing, and is free to take when its person cannot
	// check any more.
	if code, raw := h.give(lead, f, ann, false); code != http.StatusOK {
		t.Fatalf("give = %d %s", code, raw)
	}
	h.losesA(ann)
	if code, _ := h.as(ann, http.MethodGet, f.String(), nil); code != http.StatusNotFound {
		t.Errorf("the reviewer opens a finding outside their data: %d", code)
	}
	if ids := h.list(ann, "reviewer=me"); len(ids) != 0 {
		t.Errorf("the reviewer lists a finding outside their data: %v", ids)
	}
	if p := h.people(f); p.Reviewer == nil || p.Reviewer.Able {
		t.Errorf("reviewer = %+v, want Ann, not able", p.Reviewer)
	}
	bob := h.member("Bob", rvVerify)
	if code, raw := h.give(bob, f, bob, false); code != http.StatusOK {
		t.Errorf("take the place of somebody not able = %d %s", code, raw)
	}
	if ids := h.list(lead, "reviewer=nobody"); slices.Contains(ids, f.String()) {
		t.Error("reviewer=nobody lists a finding Bob checks")
	}
	h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, bob.String())
	if ids := h.list(lead, "reviewer=nobody"); !slices.Contains(ids, f.String()) {
		t.Error("reviewer=nobody leaves out a finding whose reviewer is suspended")
	}

	if code, _ := h.give(lead, h.findingB, lead, false); code != http.StatusNotFound {
		t.Errorf("a finding outside one's data = %d", code)
	}
	other := newReviewerHarness(t)
	if code, _ := h.give(lead, other.findingA, lead, false); code != http.StatusNotFound {
		t.Errorf("another organization's finding = %d", code)
	}
	if code := h.free(lead, other.findingA); code != http.StatusNotFound {
		t.Errorf("letting go of another organization's finding = %d", code)
	}
	if code, _ := h.as(lead, http.MethodGet, other.findingA.String()+"/possible-reviewers", nil); code != http.StatusNotFound {
		t.Errorf("who may check another organization's finding = %d", code)
	}
	if code, _ := h.give(lead, f, other.member("Stranger", rvVerify), true); code != http.StatusBadRequest {
		t.Errorf("another organization's person = %d", code)
	}
}

func TestReviewer_PentestHasItsOwn_DB(t *testing.T) {
	h := newReviewerHarness(t)
	f := h.addFindingOnA("new", "rv")
	h.exec(`UPDATE findings SET source = 'pentest' WHERE id = $1`, f.String())
	code, raw := h.do(h.owner, true, http.MethodPut, "/api/v1/findings/"+f.String()+"/reviewer", map[string]any{"user_id": h.owner.String()})
	if code < 400 || code >= 500 {
		t.Errorf("a reviewer for a pentest finding = %d %s", code, raw)
	}
	if n := h.count(`SELECT COUNT(*) FROM findings WHERE id = $1 AND reviewer_id IS NOT NULL`, f.String()); n != 0 {
		t.Error("a pentest finding has a reviewer")
	}
}

// Scenario 13.
func TestReviewer_TwoTakeAtOnce_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, bob := h.member("Ann", rvVerify), h.member("Bob", rvVerify)
	for range 5 {
		f := h.addFindingOnA("new", "rv")
		codes := make([]int, 2)
		var wg sync.WaitGroup
		for i, who := range []shared.ID{ann, bob} {
			wg.Go(func() { codes[i], _ = h.give(who, f, who, false) })
		}
		wg.Wait()
		slices.Sort(codes)
		if !slices.Equal(codes, []int{http.StatusOK, http.StatusConflict}) || h.entries(f, "reviewer_set") != 1 {
			t.Fatalf("two at once = %v, %d entries", codes, h.entries(f, "reviewer_set"))
		}
	}
}

// The place changes between the reading and the writing: one that is free by
// then is still given, one that somebody else got is not.
func TestReviewer_LetGoWhileItIsGiven_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, bob, cam := h.member("Ann", rvVerify), h.member("Bob", rvVerify), h.member("Cam", rvVerify)
	lead := h.member("Lead", rvVerify, rvAssign)
	for name, c := range map[string]struct {
		meanwhile any
		code      int
		want      shared.ID
	}{"let go": {nil, http.StatusOK, bob}, "somebody else": {cam.String(), http.StatusConflict, cam}} {
		f := h.addFindingOnA("new", "rv")
		if code, raw := h.give(ann, f, ann, false); code != http.StatusOK {
			t.Fatalf("take = %d %s", code, raw)
		}
		tx, err := h.db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(context.Background(), `UPDATE findings SET reviewer_id = $2::uuid, reviewer_at = now() WHERE id = $1`, f.String(), c.meanwhile); err != nil {
			t.Fatal(err)
		}
		var code int
		var raw string
		done := make(chan struct{})
		go func() { defer close(done); code, raw = h.give(lead, f, bob, true) }()
		blocked := false
		for end := time.Now().Add(20 * time.Second); !blocked && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			blocked = h.count(`SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database()
				AND wait_event_type = 'Lock' AND query LIKE '%unnest($2::uuid[], $3::uuid[]) AS w(id, old)%'`) > 0
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		<-done
		if !blocked {
			t.Fatalf("%s: the write never waited for the other one", name)
		}
		if code != c.code {
			t.Errorf("%s: %d %s, want %d", name, code, raw, c.code)
		}
		h.wantReviewer(name, f, c.want)
		if n := h.audits(f, "finding.reviewer_set"); c.code == http.StatusOK && n != 2 {
			t.Errorf("%s: %d audit entries, want 2", name, n)
		}
	}
}

// Scenario 7: what counts as a decision, and whose.
func TestReviewer_FirstDecision_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, bob := h.member("Ann", rvVerify, rvStatus), h.member("Bob", rvVerify, rvStatus)
	plain := h.member("Plain", rvStatus)
	move := func(who, f shared.ID, status string) {
		t.Helper()
		if code, raw := h.as(who, http.MethodPatch, f.String()+"/status", map[string]any{"status": status}); code != http.StatusOK {
			t.Fatalf("status %s = %d %s", status, code, raw)
		}
	}
	rejectFix := func(who, f shared.ID) {
		t.Helper()
		if code, raw := h.as(who, http.MethodPost, "actions/reject-fix", map[string]any{"finding_ids": []string{f.String()}, "reason": "still there"}); code != http.StatusOK {
			t.Fatalf("reject fix = %d %s", code, raw)
		}
	}

	f := h.addFindingOnA("new", "rv1")
	move(plain, f, "confirmed")
	h.wantReviewer("confirmed without findings:verify", f, shared.ID{})
	f = h.addFindingOnA("new", "rv2")
	move(ann, f, "confirmed")
	h.wantReviewer("confirmed", f, ann)
	if n := h.count(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND changes->>'reason' = 'first_decision'`, f.String()); n != 1 {
		t.Errorf("%d entries say first decision, want 1", n)
	}
	h.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, f.String())
	rejectFix(bob, f)
	h.wantReviewer("a second person rejects the fix", f, ann)

	f = h.addFindingOnA("fix_applied", "rv3")
	rejectFix(bob, f)
	h.wantReviewer("the first to reject the fix", f, bob)

	f = h.addFindingOnA("confirmed", "rv4")
	move(ann, f, "in_progress")
	h.wantReviewer("starting the fix is no decision", f, shared.ID{})

	f = h.addFindingOnA("confirmed", "rv5")
	if _, err := h.vuln.RequestApproval(h.ctxOf(ann), finding.RequestApprovalInput{TenantID: h.tenant.String(), FindingID: f.String(),
		RequestedBy: ann.String(), RequestedStatus: "false_positive", ClosureReason: "vulnerable_code_not_present", Justification: strings.Repeat("the code is not there ", 5)}); err != nil {
		t.Fatal(err)
	}
	h.wantReviewer("asked for a false positive", f, ann)

	f = h.addFindingOnA("new", "rv6")
	h.losesA(ann)
	h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f.String(), ann.String())
	// The assignee works on the finding without the asset, but the place of
	// reviewer goes by the asset alone, so deciding this way fills nothing.
	if code, raw := h.as(ann, http.MethodPatch, f.String()+"/status", map[string]any{"status": "confirmed"}); code != http.StatusOK {
		t.Errorf("the assignee without the asset = %d %s, want 200", code, raw)
	}
	h.wantReviewer("the assignee without the asset", f, shared.ID{})
}

// R5: what a person's application decides by itself is their decision, but
// nobody looked, so the place stays free. A press by the person fills it.
func TestReviewer_AnApplicationDecidesAlone_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann := h.member("Ann", rvVerify, rvStatus)
	app := vialabel.Connected(h.tenant, ann, "https://agent.example.com/client", "Helper")
	key := vialabel.APIKey(h.tenant, &ann, shared.NewID().String(), "nightly")
	for name, c := range map[string]struct {
		ctx  context.Context
		want shared.ID
	}{
		"by a standing permission": {finding.WithoutAsking(vialabel.With(h.ctxOf(ann), app)), shared.ID{}},
		"pressed for this finding": {vialabel.With(h.ctxOf(ann), app), ann},
		"an API key":               {vialabel.With(h.ctxOf(ann), key), shared.ID{}},
	} {
		f := h.addFindingOnA("new", "rv-"+name)
		if _, err := h.vuln.UpdateFindingStatus(c.ctx, f.String(), h.tenant.String(), finding.UpdateFindingStatusInput{
			Status: "confirmed", ActorID: ann.String(), HasVerifyPermission: true}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h.wantReviewer(name, f, c.want)
		if p := h.people(f); p.TriagedBy == nil || p.TriagedBy.ID != ann.String() || p.TriageDecision != "confirmed" {
			t.Errorf("%s: decided by %+v %q, want Ann", name, p.TriagedBy, p.TriageDecision)
		}
	}
}

func TestReviewer_KeepOpenIsADecision_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann := h.member("Ann", rvVerify)
	f := h.addFindingOnA("confirmed", "rv")
	h.exec(`UPDATE findings SET last_seen_at = now() - interval '2 days' WHERE id = $1`, f.String())
	id := shared.NewID()
	h.exec(`INSERT INTO finding_closure_proposals (id, tenant_id, finding_id, method, evidence_at) VALUES ($1, $2, $3, 'covered_scan', now())`,
		id.String(), h.tenant.String(), f.String())
	code, raw := h.as(ann, http.MethodPost, "closure/proposals/decide",
		map[string]any{"proposal_ids": []string{id.String()}, "decision": "dismiss", "reason": "still_present_manual_check", "note": "seen today"})
	if code != http.StatusOK {
		t.Fatalf("keep open = %d %s", code, raw)
	}
	h.wantReviewer("keep open", f, ann)
	if p := h.people(f); p.TriagedBy == nil || p.TriagedBy.ID != ann.String() || p.TriageDecision != "kept_open" {
		t.Errorf("last decision = %+v %q", p.TriagedBy, p.TriageDecision)
	}
}

// R11: whose AI works on it is shown, and takes nothing.
func TestReviewer_AskingAnAITakesNothing_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, bob := h.member("Ann", rvVerify), h.member("Bob", rvVerify)
	f := h.addFindingOnA("new", "rv")
	h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, requested_by, status) VALUES ($1, $2, 'manual', $3, 'pending')`,
		h.tenant.String(), f.String(), ann.String())
	p := h.people(f)
	if p.Reviewer != nil || p.ReviewerAI == nil || p.ReviewerAI.ID != ann.String() {
		t.Errorf("reviewer %+v, AI of %+v", p.Reviewer, p.ReviewerAI)
	}
	if code, raw := h.give(bob, f, bob, false); code != http.StatusOK {
		t.Errorf("take while an AI works on it = %d %s", code, raw)
	}
	h.exec(`UPDATE ai_triage_results SET status = 'failed' WHERE finding_id = $1`, f.String())
	if p := h.people(f); p.ReviewerAI != nil {
		t.Errorf("AI of %+v after the run ended", p.ReviewerAI)
	}
}

// Scenarios 11 and 15: the filters, and who decided last.
func TestReviewer_FiltersAndLastDecision_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, bob := h.member("Ann", rvVerify, rvStatus), h.member("Bob", rvVerify, rvStatus)
	mine, free, bobs := h.addFindingOnA("new", "a"), h.addFindingOnA("new", "b"), h.addFindingOnA("confirmed", "c")
	h.give(ann, mine, ann, false)
	h.give(bob, bobs, bob, false)
	has := func(who shared.ID, query string, want ...shared.ID) {
		t.Helper()
		got := h.list(who, query)
		for _, f := range []shared.ID{mine, free, bobs} {
			if slices.Contains(got, f.String()) != slices.Contains(want, f) {
				t.Errorf("%s: lists %v", query, got)
			}
		}
	}
	has(ann, "reviewer=me", mine)
	has(ann, "reviewer=nobody", free)
	has(ann, "reviewer_id="+bob.String(), bobs)
	has(bob, "reviewer=me&turn=check")
	has(bob, "reviewer=nobody&turn=check", free)

	if code, raw := h.as(bob, http.MethodPatch, mine.String()+"/status", map[string]any{"status": "confirmed"}); code != http.StatusOK {
		t.Fatalf("confirm = %d %s", code, raw)
	}
	p := h.people(mine)
	if p.who() != ann.String() || p.TriagedBy == nil || p.TriagedBy.ID != bob.String() || p.TriageDecision != "confirmed" {
		t.Errorf("reviewer %s, decided by %+v %q", p.who(), p.TriagedBy, p.TriageDecision)
	}
	has(bob, "triaged_by=me", mine)
	has(ann, "triaged_by=me")
	has(ann, "triaged_by_id="+bob.String(), mine)
	h.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, mine.String())
	time.Sleep(5 * time.Millisecond)
	h.as(ann, http.MethodPatch, mine.String()+"/status", map[string]any{"status": "confirmed"})
	has(bob, "triaged_by=me")
	has(ann, "triaged_by=me", mine)

	code, raw := h.as(ann, http.MethodGet, "reviewer-counts?reviewer=nobody", nil)
	var n struct {
		Mine        int `json:"mine"`
		Nobody      int `json:"nobody"`
		TriagedByMe int `json:"triaged_by_me"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &n) != nil || n.Mine != 1 || n.TriagedByMe != 1 || n.Nobody != len(h.list(ann, "reviewer=nobody")) {
		t.Errorf("counts = %d %s", code, raw)
	}
	code, raw = h.as(ann, http.MethodGet, "quick-views?practice=all&views=to_review_free", nil)
	if code != http.StatusOK || !strings.Contains(raw, `"key":"to_review_free"`) || strings.Contains(raw, `"key":"active"`) {
		t.Errorf("quick view = %d %s", code, raw)
	}
	if _, raw := h.as(ann, http.MethodGet, "quick-views", nil); strings.Contains(raw, "to_review") {
		t.Errorf("the reviewer's views are counted without being asked for: %s", raw)
	}
	h.perms[ann] = append(h.perms[ann], string(permission.FindingsExport))
	if code, raw := h.as(ann, http.MethodGet, "export?format=ndjson&reviewer=me", nil); code != http.StatusOK || !strings.Contains(raw, `"reviewer":"Ann"`) || !strings.Contains(raw, `"triaged_by":"Ann"`) {
		t.Errorf("export = %d %s", code, raw)
	}
}

// Scenario 15: a decision counts while the finding is not new again.
func TestReviewer_ADecisionTakenBack_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann := h.member("Ann", rvVerify, rvStatus, string(permission.FindingsExport))
	bob := h.member("Bob", rvVerify, rvStatus)
	f := h.addFindingOnA("false_positive", "back")
	h.exec(`UPDATE findings SET tool_name = 'rvback' WHERE id = $1`, f.String())
	h.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, created_at)
		VALUES ($1, $2, 'status_changed', 'user', $3, '{"old_status": "new", "new_status": "false_positive"}', 'api', now() - interval '1 hour')`,
		h.tenant.String(), f.String(), ann.String())
	want := func(what string, who shared.ID, decision string) {
		t.Helper()
		p := h.people(f)
		_, listed := h.as(ann, http.MethodGet, "?per_page=100&tool_name=rvback", nil)
		_, exported := h.as(ann, http.MethodGet, "export?format=csv&tool_name=rvback", nil)
		_, line, _ := strings.Cut(strings.TrimSpace(exported), "\n")
		if who.IsZero() {
			if p.TriagedBy != nil || p.TriageDecision != "" || strings.Contains(listed, `"triage`) || strings.Contains(line, "Ann") || strings.Contains(line, "Bob") {
				t.Errorf("%s: decided by %+v %q, list %s, export %s", what, p.TriagedBy, p.TriageDecision, listed, line)
			}
		} else if p.TriagedBy == nil || p.TriagedBy.ID != who.String() || p.TriageDecision != decision ||
			!strings.Contains(listed, `"triage_decision":"`+decision+`"`) || !strings.Contains(line, decision) {
			t.Errorf("%s: decided by %+v %q, list %s, export %s", what, p.TriagedBy, p.TriageDecision, listed, line)
		}
		for _, x := range []shared.ID{ann, bob} {
			for _, q := range []string{"triaged_by=me", "triaged_by_id=" + x.String()} {
				if got := slices.Contains(h.list(x, q), f.String()); got != (x == who) {
					t.Errorf("%s: %s lists it: %v", what, q, got)
				}
			}
			var n struct {
				TriagedByMe int `json:"triaged_by_me"`
			}
			if _, raw := h.as(x, http.MethodGet, "reviewer-counts", nil); json.Unmarshal([]byte(raw), &n) != nil || (n.TriagedByMe == 1) != (x == who) {
				t.Errorf("%s: the count is %d", what, n.TriagedByMe)
			}
		}
	}
	want("decided", ann, "false_positive")
	h.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, f.String())
	want("new again", shared.ID{}, "")
	if h.entries(f, "status_changed") == 0 {
		t.Error("the timeline lost the decision")
	}
	if code, raw := h.as(bob, http.MethodPatch, f.String()+"/status", map[string]any{"status": "confirmed"}); code != http.StatusOK {
		t.Fatalf("confirm = %d %s", code, raw)
	}
	want("decided again by somebody else", bob, "confirmed")
	h.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, f.String())
	want("a fix is reported", bob, "confirmed")
}

// Scenario 12: many at once, chosen and by filter.
func TestReviewer_ManyAtOnce_DB(t *testing.T) {
	h := newReviewerHarness(t)
	lead, ann := h.member("Lead", rvVerify, rvAssign, rvBulk), h.member("Ann", rvVerify)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		lead.String(), h.tenant.String(), h.assetB.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT g.id, $1, CASE WHEN g.i <= 10 THEN $3::uuid ELSE $2::uuid END, 'sast', 'rvb', 'rvb', 'low', g.id::text, 'new'
		FROM (SELECT uuid_generate_v7() AS id, i FROM generate_series(1, 650) i) g`, h.tenant.String(), h.assetA.String(), h.assetB.String())
	run := func(extra map[string]any) (int, brOperation, string) {
		t.Helper()
		body := map[string]any{"filter": map[string]any{"tool_name": "rvb"}, "expected_count": 650}
		for k, v := range extra {
			body[k] = v
		}
		code, raw := h.as(lead, http.MethodPost, "bulk/by-filter/reviewer", body)
		var out struct {
			Operation brOperation `json:"operation"`
		}
		_ = json.Unmarshal([]byte(raw), &out)
		return code, out.Operation, raw
	}
	if code, _, raw := run(nil); code != http.StatusUnprocessableEntity && code != http.StatusBadRequest {
		t.Fatalf("neither user_id nor free = %d %s", code, raw)
	}
	// Ann does not see the ten on B1: those are left out, with the reason.
	code, op, raw := run(map[string]any{"user_id": ann.String()})
	if code != http.StatusOK || op.Succeeded != 640 || op.Skipped != 10 {
		t.Fatalf("by filter = %d %+v %.300s", code, op, raw)
	}
	if n := h.count(`SELECT COUNT(*) FROM findings WHERE tool_name = 'rvb' AND tenant_id = $1 AND reviewer_id = $2`, h.tenant.String(), ann.String()); n != 640 {
		t.Errorf("%d changed, want 640", n)
	}
	if n := h.notices(ann); n != 1 {
		t.Errorf("%d notices, want 1", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM finding_activities a JOIN findings f ON f.id = a.finding_id
		WHERE f.tool_name = 'rvb' AND f.tenant_id = $1 AND a.activity_type = 'reviewer_set'`, h.tenant.String()); n != 640 {
		t.Errorf("%d timeline entries, want 640", n)
	}
	if n := h.count(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.reviewer_set'`, h.tenant.String()); n != 640 {
		t.Errorf("%d audit entries, want 640", n)
	}

	// Chosen findings: Bob without findings:assign gets the free ones only.
	bob := h.member("Bob", rvVerify, rvBulk)
	taken, open := h.addFindingOnA("new", "x"), h.addFindingOnA("new", "y")
	h.give(ann, taken, ann, false)
	code, raw = h.as(bob, http.MethodPost, "bulk/reviewer", map[string]any{"user_id": bob.String(), "replace": true,
		"finding_ids": []string{taken.String(), open.String(), h.findingB.String(), open.String()}})
	var res struct{ Updated, Skipped int }
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &res) != nil || res.Updated != 1 || !strings.Contains(raw, "Ann") {
		t.Errorf("chosen = %d %s", code, raw)
	}
	h.wantReviewer("taken", taken, ann)
	h.wantReviewer("open", open, bob)
	if h.count(`SELECT COUNT(*) FROM findings WHERE id = $1 AND reviewer_id IS NOT NULL`, h.findingB.String()) != 0 {
		t.Error("a finding outside Bob's data was changed")
	}
	res.Updated = 0
	code, raw = h.as(bob, http.MethodPost, "bulk/reviewer", map[string]any{"free": true, "finding_ids": []string{taken.String(), open.String()}})
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &res) != nil || res.Updated != 1 {
		t.Errorf("free = %d %s", code, raw)
	}
	h.wantReviewer("own place freed", open, shared.ID{})
	h.wantReviewer("somebody else's kept", taken, ann)
	if code, _ := h.as(ann, http.MethodPost, "bulk/reviewer", map[string]any{"free": true, "finding_ids": []string{taken.String()}}); code != http.StatusForbidden {
		t.Errorf("many without findings:bulk_update = %d", code)
	}
}

// The place is not part of the finding's own write: a person who has the
// finding open is not refused because somebody took it.
func TestReviewer_KeepsTheRowVersion_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann := h.member("Ann", rvVerify)
	f := h.addFindingOnA("new", "rv")
	version := func() int { return h.count(`SELECT row_version FROM findings WHERE id = $1`, f.String()) }
	before := version()
	if code, raw := h.give(ann, f, ann, false); code != http.StatusOK {
		t.Fatalf("take = %d %s", code, raw)
	}
	if version() != before {
		t.Error("taking a finding changes its row version")
	}
	h.exec(`UPDATE findings SET severity = 'low' WHERE id = $1`, f.String())
	if version() != before+1 {
		t.Error("another write does not")
	}
}

// Freeing the place is behind findings:read, so that anybody can let go of
// their own place; somebody who only reads frees nobody else's.
func TestReviewer_AReaderFreesOnlyTheirOwnPlace_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann, reader := h.member("Ann", rvVerify), h.member("Reader")
	f := h.addFindingOnA("new", "rv")
	if code, raw := h.give(ann, f, ann, false); code != http.StatusOK {
		t.Fatalf("take = %d %s", code, raw)
	}
	if code := h.free(reader, f); code != http.StatusForbidden {
		t.Errorf("a reader frees another's place = %d, want 403", code)
	}
	h.wantReviewer("after a reader tried", f, ann)

	h.exec(`UPDATE findings SET reviewer_id = $2 WHERE id = $1`, f.String(), reader.String())
	if code := h.free(reader, f); code != http.StatusOK {
		t.Errorf("a reader frees their own place = %d, want 200", code)
	}
	h.wantReviewer("after letting go", f, shared.ID{})

	// findings:verify alone frees another's place only when its person cannot
	// check any more.
	bob := h.member("Bob", rvVerify)
	if code, raw := h.give(ann, f, ann, false); code != http.StatusOK {
		t.Fatalf("take again = %d %s", code, raw)
	}
	if code := h.free(bob, f); code != http.StatusForbidden {
		t.Errorf("verify only frees a place whose person can check = %d, want 403", code)
	}
	h.wantReviewer("after Bob tried", f, ann)
	h.losesA(ann)
	if code := h.free(bob, f); code != http.StatusOK {
		t.Errorf("verify only frees a place whose person cannot check = %d, want 200", code)
	}
	h.wantReviewer("freed", f, shared.ID{})
}
