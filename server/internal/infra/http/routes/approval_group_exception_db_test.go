package routes

// Group-level exceptions on remediation tasks
// (server/docs/rfcs/RFC-111-approval-policy.md §7) through the real routes and
// database: one request over the task's open findings, the group tier is the
// highest member tier, each member ends at its own cap, member requests are
// decided only with the group, the last approval applies every member,
// rejection and cancellation close the members, asset owners of any member
// are excluded, and another organization reaches nothing.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type groupExceptionHarness struct {
	*approvalPolicyHarness
	tasks *remediationapp.TaskService
	rec   *approvalNoticeRecorder
}

func newGroupExceptionHarness(t *testing.T) *groupExceptionHarness {
	gate := &approverStepUp{}
	out := &groupExceptionHarness{approvalPolicyHarness: &approvalPolicyHarness{findingApprovalHarness: &findingApprovalHarness{}, stepUp: gate},
		rec: &approvalNoticeRecorder{}}
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		svc := finding.NewVulnerabilityService(postgres.NewVulnerabilityRepository(db), postgres.NewFindingRepository(db), log)
		svc.SetApprovalRepository(postgres.NewFindingApprovalRepository(db))
		actors := postgres.NewScopeActorRepository(db)
		svc.SetSoloApproval(actors, nil, ts)
		svc.SetApprovalNotifier(actors, out.rec, nil, "")
		svc.SetAssigneeChecker(postgres.NewAccessControlRepository(db))
		svc.SetStepUpGate(gate)
		vh := handler.NewVulnerabilityHandler(svc, validator.New(), log)
		vh.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		svc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		vh.SetFindingApprovalSettings(ts)
		vh.SetApprovalMemberNamer(actors)
		hs.Vulnerability = vh
		tasks := remediationapp.NewTaskService(postgres.NewRemediationTaskRepository(db), log)
		tasks.SetExceptionRequester(svc)
		tasks.SetAuditLogger(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		hs.RemediationTask = handler.NewRemediationTaskHandler(tasks, log)
		out.svc, out.tasks = svc, tasks
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	out.authzPolicyHarness = newChangeAuditHarness(t)
	return out
}

func (h *groupExceptionHarness) org() string {
	id := h.tenantWithFindings()
	// These tests are about a second person deciding the group: the levels
	// ask for one (the default is one person, see
	// TestGroupException_DecidedAloneUnderTheLevels_DB).
	setFPLevel(h.findingApprovalHarness, id, `{"fp_approval":"all","accept_approval":"all"}`)
	h.t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM approval_batches WHERE tenant_id = $1`,
			`DELETE FROM remediation_task_members WHERE tenant_id = $1`,
			`DELETE FROM remediation_task_events WHERE tenant_id = $1`,
			`DELETE FROM remediation_tasks WHERE tenant_id = $1`,
			`DELETE FROM remediation_actions WHERE tenant_id = $1`,
		} {
			_, _ = h.db.ExecContext(context.Background(), q, id)
		}
	})
	return id
}

// task creates a task over the findings (as the platform, unrestricted).
func (h *groupExceptionHarness) task(tenantID string, findings ...string) string {
	h.t.Helper()
	tid := shared.MustIDFromString(tenantID)
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, shared.MustIDFromString(f))
	}
	t, err := h.tasks.CreateTask(context.Background(), remediationapp.CreateTaskInput{
		TenantID: tid, Title: "No window until December " + uuid.NewString()[:6], FindingIDs: ids,
	}, auditapp.AuditContext{})
	if err != nil {
		h.t.Fatalf("create task: %v", err)
	}
	return t.ID.String()
}

type previewOut struct {
	Evaluation struct {
		Tier     string `json:"tier"`
		Required int    `json:"approvals_required"`
	} `json:"evaluation"`
	Members []struct {
		FindingID string  `json:"finding_id"`
		Tier      string  `json:"tier"`
		End       *string `json:"end"`
		Shortened bool    `json:"shortened"`
		Skipped   string  `json:"skipped"`
	} `json:"members"`
	Included int `json:"included"`
	Skipped  int `json:"skipped"`
}

type batchOut struct {
	ID        string   `json:"id"`
	Status    string   `json:"status"`
	Tier      string   `json:"tier"`
	Required  int      `json:"approvals_required"`
	Collected int      `json:"approvals_collected"`
	Members   int      `json:"member_count"`
	Applied   *int     `json:"applied"`
	Canceled  []string `json:"canceled"`
	Shortened *int     `json:"shortened"`
}

func acceptBody(days int) string {
	end := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	return `{"requested_status":"accepted","closure_reason":"risk_accepted","justification":"no maintenance window until 1 December for this fleet","expires_at":"` + end + `"}`
}

// acceptBodyAt is acceptBody with the task's current version, as a client that
// just read the task sends it (a request names the version it was based on).
func (h *groupExceptionHarness) acceptBodyAt(task string, days int) string {
	h.t.Helper()
	// The open findings of the task are decided at this version; moves bump
	// it, so a stale view is refused.
	var v int
	if err := h.db.QueryRowContext(context.Background(), `SELECT version FROM remediation_tasks WHERE id = $1`, task).Scan(&v); err != nil {
		h.t.Fatalf("read task version: %v", err)
	}
	return strings.Replace(acceptBody(days), `{"requested_status"`, fmt.Sprintf(`{"version":%d,"requested_status"`, v), 1)
}

func TestGroupException_RequestApproveCaps_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org, other := h.org(), h.org()
	requester, a1, a2 := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	outsider := h.member(other, "owner")

	low, _ := h.findingOnAsset(org, "low")
	medium, _ := h.findingOnAsset(org, "medium")
	kev, _ := h.findingOnAsset(org, "low")
	h.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, kev)
	pendingAlready, _ := h.findingOnAsset(org, "low")
	task := h.task(org, low, medium, kev, pendingAlready)
	h.requestAccept(requester, pendingAlready) // a pending request of its own

	var p previewOut
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception/preview", acceptBody(120), http.StatusOK)), &p)
	if p.Evaluation.Tier != "dual" || p.Evaluation.Required != 2 || p.Included != 3 || p.Skipped != 1 {
		t.Fatalf("preview: %+v", p)
	}
	for _, m := range p.Members {
		switch m.FindingID {
		case kev:
			// KEV: 30-day cap, the requested 120 days is cut for this member.
			if !m.Shortened || m.End == nil {
				t.Fatalf("KEV member not shortened: %+v", m)
			}
		case low:
			if m.Shortened {
				t.Fatalf("low member shortened: %+v", m)
			}
		case pendingAlready:
			if m.Skipped != "pending_request" {
				t.Fatalf("member with a pending request: %+v", m)
			}
		}
	}
	h.expect(outsider, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception/preview", acceptBody(120), http.StatusNotFound)

	var b batchOut
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 120), http.StatusCreated)), &b)
	if b.Status != "pending" || b.Tier != "dual" || b.Members != 3 {
		t.Fatalf("batch: %+v", b)
	}
	// One pending exception per task.
	h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 120), http.StatusConflict)

	// A member request cannot be decided alone.
	var memberID string
	if err := h.db.QueryRowContext(context.Background(), `SELECT id FROM finding_status_approvals WHERE batch_id = $1 LIMIT 1`, b.ID).Scan(&memberID); err != nil {
		t.Fatal(err)
	}
	_, body := h.approve(a1, memberID, http.StatusConflict)
	if code, _ := refusalReason(t, body); code != "BATCH_MEMBER" {
		t.Fatalf("member decided alone: %s", body)
	}
	// Another organization reaches nothing.
	h.expect(outsider, http.MethodGet, "/api/v1/approvals/batches/"+b.ID, "", http.StatusNotFound)
	h.expect(outsider, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusNotFound)
	// The requester never approves.
	h.expect(requester, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusBadRequest)

	var first batchOut
	_ = json.Unmarshal([]byte(h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusOK)), &first)
	if first.Status != "pending" || first.Collected != 1 {
		t.Fatalf("first approval: %+v", first)
	}
	if findingStatusOf(h.findingApprovalHarness, low) != "confirmed" {
		t.Fatal("one approval applied a dual group")
	}
	var done batchOut
	_ = json.Unmarshal([]byte(h.expect(a2, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusOK)), &done)
	if done.Status != "approved" || done.Applied == nil || *done.Applied != 3 || done.Shortened == nil || *done.Shortened != 1 {
		t.Fatalf("second approval: %+v", done)
	}
	for _, f := range []string{low, medium, kev} {
		if st := findingStatusOf(h.findingApprovalHarness, f); st != "accepted" {
			t.Fatalf("member %s: %s", f, st)
		}
	}
	// Each member ends at its own cap: KEV within 30 days, low at the requested 120.
	var kevDays, lowDays float64
	_ = h.db.QueryRowContext(context.Background(), `SELECT EXTRACT(EPOCH FROM acceptance_expires_at - now())/86400 FROM findings WHERE id = $1`, kev).Scan(&kevDays)
	_ = h.db.QueryRowContext(context.Background(), `SELECT EXTRACT(EPOCH FROM acceptance_expires_at - now())/86400 FROM findings WHERE id = $1`, low).Scan(&lowDays)
	if kevDays > 30.1 || lowDays < 119 {
		t.Fatalf("member ends: KEV %.1f days, low %.1f days", kevDays, lowDays)
	}
	if findingStatusOf(h.findingApprovalHarness, pendingAlready) != "confirmed" {
		t.Fatal("the skipped member changed")
	}
	if n := h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding_approval.batch_approved'`, org); n != 1 {
		t.Fatalf("group approval audited %d times", n)
	}
	if n := h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'remediation_task.exception_requested'`, org); n != 1 {
		t.Fatalf("exception request audited %d times", n)
	}
}

func TestGroupException_RejectCancelOwnersAndMoves_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org := h.org()
	requester, owner, a1, a2 := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")

	// Reject closes every member.
	f1, _ := h.findingOnAsset(org, "low")
	f2, _ := h.findingOnAsset(org, "medium")
	task := h.task(org, f1, f2)
	var b batchOut
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)), &b)
	if b.Tier != "peer" {
		t.Fatalf("low/medium group tier %s", b.Tier)
	}
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/reject", `{"reason":""}`, http.StatusBadRequest)
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/reject", `{"reason":"patch is scheduled this week"}`, http.StatusOK)
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE batch_id = $1 AND status = 'rejected'`, b.ID); n != 2 {
		t.Fatalf("rejected members: %d", n)
	}
	h.expect(a2, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusConflict)

	// Cancel: only the requester.
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)), &b)
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/cancel", "", http.StatusForbidden)
	h.expect(requester, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/cancel", "", http.StatusOK)

	// The owner of any member's asset is excluded from the whole group; a
	// member that moved before the decision is canceled, the others apply.
	g1, asset := h.findingOnAsset(org, "low")
	g2, _ := h.findingOnAsset(org, "low")
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, asset, owner.id)
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM asset_owners WHERE asset_id = $1`, asset)
	})
	task2 := h.task(org, g1, g2)
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task2+"/exception", h.acceptBodyAt(task2, 30), http.StatusCreated)), &b)
	_, body := h.do(owner, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "")
	if code, reason := refusalReason(t, body); code != "APPROVER_NOT_ELIGIBLE" || reason != "asset_owner" {
		t.Fatalf("owner of one member's asset: %s", body)
	}
	h.exec(`UPDATE findings SET status = 'resolved', closure_reason = 'fixed' WHERE id = $1`, g2)
	var done batchOut
	_ = json.Unmarshal([]byte(h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusOK)), &done)
	if done.Status != "approved" || done.Applied == nil || *done.Applied != 1 || len(done.Canceled) != 1 || done.Canceled[0] != g2 {
		t.Fatalf("group with a moved member: %+v", done)
	}
	if findingStatusOf(h.findingApprovalHarness, g1) != "accepted" || findingStatusOf(h.findingApprovalHarness, g2) != "resolved" {
		t.Fatal("members after the decision")
	}

	// The list shows the organization's groups.
	var list struct {
		Data  []batchOut `json:"data"`
		Total int        `json:"total"`
	}
	_ = json.Unmarshal([]byte(h.expect(a1, http.MethodGet, "/api/v1/approvals/batches?status=approved", "", http.StatusOK)), &list)
	if list.Total != 1 || len(list.Data) != 1 {
		t.Fatalf("approved groups listed: %+v", list)
	}
}

// A finding that left the task after the exception was requested is not
// decided by it: approving the group cancels that member (with a timeline
// entry) and leaves the finding as it was.
func TestGroupException_FindingThatLeftTheTaskIsNotDecided_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org := h.org()
	requester, a1 := h.member(org, "admin"), h.member(org, "admin")
	stays, _ := h.findingOnAsset(org, "low")
	leaves, _ := h.findingOnAsset(org, "low")
	task := h.task(org, stays, leaves)
	var b batchOut
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)), &b)
	if b.Members != 2 || b.Required != 1 {
		t.Fatalf("batch: %+v", b)
	}
	h.exec(`UPDATE remediation_task_members SET left_at = now(), left_reason = 'moved' WHERE task_id = $1 AND finding_id = $2`, task, leaves)

	var done batchOut
	_ = json.Unmarshal([]byte(h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusOK)), &done)
	if done.Status != "approved" || done.Applied == nil || *done.Applied != 1 || len(done.Canceled) != 1 || done.Canceled[0] != leaves {
		t.Fatalf("approval: %+v", done)
	}
	if st := findingStatusOf(h.findingApprovalHarness, stays); st != "accepted" {
		t.Fatalf("the member on the task is %s", st)
	}
	if st := findingStatusOf(h.findingApprovalHarness, leaves); st != "confirmed" {
		t.Fatalf("the finding that left the task was decided: %s", st)
	}
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE batch_id = $1 AND finding_id = $2 AND status = 'canceled'`, b.ID, leaves); n != 1 {
		t.Fatal("its member request was not canceled")
	}
	if n := h.countRows(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'approval_canceled' AND changes->>'reason' = 'finding_left_task'`, leaves); n != 1 {
		t.Fatal("no timeline entry for the canceled member")
	}
}

// The batches list filters by source (the task), so a task's page reads its
// own exceptions only; a malformed source id is refused.
func TestGroupException_ListFiltersBySource_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org := h.org()
	requester := h.member(org, "admin")
	f1, _ := h.findingOnAsset(org, "low")
	f2, _ := h.findingOnAsset(org, "low")
	t1, t2 := h.task(org, f1), h.task(org, f2)
	for _, task := range []string{t1, t2} {
		h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)
	}
	var list struct {
		Data []struct {
			SourceID string `json:"source_id"`
		} `json:"data"`
		Total int `json:"total"`
	}
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodGet, "/api/v1/approvals/batches?source_id="+t1, "", http.StatusOK)), &list)
	if list.Total != 1 || len(list.Data) != 1 || list.Data[0].SourceID != t1 {
		t.Fatalf("filtered list: %+v", list)
	}
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodGet, "/api/v1/approvals/batches", "", http.StatusOK)), &list)
	if list.Total != 2 {
		t.Fatalf("unfiltered list: %+v", list)
	}
	h.expect(requester, http.MethodGet, "/api/v1/approvals/batches?source_id=not-an-id", "", http.StatusBadRequest)
}

// The group exceptions list names each requester (UX-043), from the caller's
// organization only: a current member is named, a user of another
// organization is not, and a member who leaves is no longer named.
func TestGroupException_ListNamesRequester_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org, other := h.org(), h.tenant()
	requester, reader := h.member(org, "admin"), h.member(org, "admin")
	outsider := h.member(other, "owner")
	h.exec(`UPDATE users SET name = 'Lan Requester' WHERE id = $1`, requester.id)
	h.exec(`UPDATE users SET name = 'Other Org Person' WHERE id = $1`, outsider.id)
	f1, _ := h.findingOnAsset(org, "low")
	f2, _ := h.findingOnAsset(org, "low")
	t1, t2 := h.task(org, f1), h.task(org, f2)
	for _, task := range []string{t1, t2} {
		h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)
	}
	// A group whose requester belongs to another organization (as after a
	// data move): never named here.
	h.exec(`UPDATE approval_batches SET requested_by = $1 WHERE tenant_id = $2 AND source_id = $3`, outsider.id, org, t2)
	type row struct {
		SourceID        string `json:"source_id"`
		RequestedBy     string `json:"requested_by"`
		RequestedByName string `json:"requested_by_name"`
	}
	list := func() map[string]row {
		var out struct {
			Data []row `json:"data"`
		}
		if err := json.Unmarshal([]byte(h.expect(reader, http.MethodGet, "/api/v1/approvals/batches", "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		m := map[string]row{}
		for _, r := range out.Data {
			m[r.SourceID] = r
		}
		return m
	}
	got := list()
	if got[t1].RequestedByName != "Lan Requester" {
		t.Fatalf("member requester not named: %+v", got[t1])
	}
	if r := got[t2]; r.RequestedByName != "" || r.RequestedBy != outsider.id {
		t.Fatalf("a user of another organization was named: %+v", r)
	}
	h.exec(`UPDATE tenant_members SET status = 'offboarded' WHERE user_id = $1 AND tenant_id = $2`, requester.id, org)
	if r := list()[t1]; r.RequestedByName != "" {
		t.Fatalf("an offboarded member is still named: %+v", r)
	}
}

// An exception request names the task version it was based on: none is a 400,
// a stale one a 409, and nothing is created for either.
func TestGroupException_RequestNeedsCurrentTaskVersion_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org := h.org()
	requester := h.member(org, "admin")
	low, _ := h.findingOnAsset(org, "low")
	task := h.task(org, low)
	url := "/api/v1/remediation/tasks/" + task + "/exception"

	h.expect(requester, http.MethodPost, url, acceptBody(30), http.StatusBadRequest)
	stale := strings.Replace(acceptBody(30), `{"requested_status"`, `{"version":999,"requested_status"`, 1)
	h.expect(requester, http.MethodPost, url, stale, http.StatusConflict)
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM approval_batches WHERE source_id = $1`, task).Scan(&n); err != nil {
		t.Fatalf("count batches: %v", err)
	}
	if n != 0 {
		t.Fatalf("a refused request created %d batch(es)", n)
	}
	h.expect(requester, http.MethodPost, url, h.acceptBodyAt(task, 30), http.StatusCreated)
}

// The requester of a group exception is told how it ended: one notice with the
// number of findings, never the justification or the rejection reason; and not
// when they withdraw it themselves.
func TestGroupException_RequesterToldOfDecision_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org := h.org()
	requester, a1 := h.member(org, "admin"), h.member(org, "admin")
	toRequester := func() []string {
		var out []string
		for _, p := range h.rec.inApp {
			if p.AudienceID != nil && p.AudienceID.String() == requester.id && strings.HasPrefix(p.Title, "Your ") {
				out = append(out, p.Title+" | "+p.Body)
			}
		}
		return out
	}
	requestWith := func(findings ...string) batchOut {
		task := h.task(org, findings...)
		var b batchOut
		_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)), &b)
		return b
	}
	request := func() batchOut {
		f1, _ := h.findingOnAsset(org, "low")
		f2, _ := h.findingOnAsset(org, "medium")
		return requestWith(f1, f2)
	}

	b := request()
	h.rec.reset()
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/reject", `{"reason":"SECRET-BATCH-REASON"}`, http.StatusOK)
	if got := toRequester(); len(got) != 1 || got[0] != "Your accepted risk group request was rejected | 2 findings" {
		t.Fatalf("rejected group notice: %v", got)
	}

	b = request()
	h.rec.reset()
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusOK)
	if got := toRequester(); len(got) != 1 || got[0] != "Your accepted risk group request was approved | 2 findings approved" {
		t.Fatalf("approved group notice: %v", got)
	}

	// One finding left out, the rest approved: the notice counts what was
	// approved (2), not what was asked for (3), and says one was left out.
	f1, _ := h.findingOnAsset(org, "low")
	f2, _ := h.findingOnAsset(org, "medium")
	f3, _ := h.findingOnAsset(org, "low")
	b = requestWith(f1, f2, f3)
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/items/"+f3+"/reject", `{"reason":"SECRET-BATCH-REASON"}`, http.StatusOK)
	h.rec.reset()
	h.expect(a1, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/approve", "", http.StatusOK)
	if got := toRequester(); len(got) != 1 || got[0] != "Your accepted risk group request was approved | 2 findings approved, 1 left out" {
		t.Fatalf("approved group notice after a finding was left out: %v", got)
	}
	for _, p := range h.rec.inApp {
		if p.Message == nil || p.AudienceID == nil || p.AudienceID.String() != requester.id {
			continue
		}
		if p.Message.Code != "finding.approval.batch_approved" || p.Message.Params["count"] != 2 {
			t.Fatalf("approved group message: %+v", p.Message)
		}
	}
	// The list and the read of the decided group count what it did: 2
	// approved, 1 left out, out of the 3 it was asked for.
	type groupCounts struct {
		ID       string `json:"id"`
		Members  int    `json:"member_count"`
		Pending  int    `json:"pending_count"`
		Approved int    `json:"approved_count"`
		LeftOut  int    `json:"left_out_count"`
		Skipped  int    `json:"skipped_count"`
	}
	var counted groupCounts
	_ = json.Unmarshal([]byte(h.expect(a1, http.MethodGet, "/api/v1/approvals/batches/"+b.ID, "", http.StatusOK)), &counted)
	if counted.Members != 3 || counted.Pending != 0 || counted.Approved != 2 || counted.LeftOut != 1 || counted.Skipped != 0 {
		t.Fatalf("decided group counts (read): %+v", counted)
	}
	var listed struct {
		Data []json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal([]byte(h.expect(a1, http.MethodGet, "/api/v1/approvals/batches?status=approved", "", http.StatusOK)), &listed)
	found := false
	for _, raw := range listed.Data {
		var row groupCounts
		_ = json.Unmarshal(raw, &row)
		if row.ID == b.ID {
			found = true
			if row.Approved != 2 || row.LeftOut != 1 || row.Members != 3 {
				t.Fatalf("decided group counts (list): %+v", row)
			}
		}
	}
	if !found {
		t.Fatal("the decided group is not listed")
	}

	b = request()
	h.rec.reset()
	h.expect(requester, http.MethodPost, "/api/v1/approvals/batches/"+b.ID+"/cancel", "", http.StatusOK)
	if got := toRequester(); len(got) != 0 {
		t.Fatalf("withdrawal produced a decision notice: %v", got)
	}
}

// Task exceptions follow the organization's levels (research note 549 F22):
// when the levels let the requester decide every member alone, the group is
// decided alone at once (tier single, each member a single-person decision);
// one member that needs a second person (an asset the requester owns) makes
// the whole group wait for one; a member without findings:approve never
// decides alone; another organization reaches nothing.
func TestGroupException_DecidedAloneUnderTheLevels_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	org, other := h.org(), h.org()
	setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"off","accept_approval":"off"}`)
	requester, member := h.member(org, "admin"), h.member(org, "member")
	outsider := h.member(other, "owner")

	low, _ := h.findingOnAsset(org, "low")
	medium, _ := h.findingOnAsset(org, "medium")
	task := h.task(org, low, medium)

	var p struct {
		previewOut
		DecidedAlone bool `json:"decided_alone"`
	}
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception/preview", acceptBody(30), http.StatusOK)), &p)
	if !p.DecidedAlone || p.Evaluation.Tier != "single" || p.Evaluation.Required != 0 || p.Included != 2 {
		t.Fatalf("preview under level never: %+v", p)
	}
	h.expect(outsider, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusNotFound)

	var b batchOut
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)), &b)
	if b.Status != "approved" || b.Tier != "single" || b.Members != 2 {
		t.Fatalf("batch decided alone: %+v", b)
	}
	for _, f := range []string{low, medium} {
		if st := findingStatusOf(h.findingApprovalHarness, f); st != "accepted" {
			t.Fatalf("member %s: %s, want accepted", f, st)
		}
	}
	if n := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE batch_id = $1 AND status = 'approved' AND single_person`, b.ID); n != 2 {
		t.Fatalf("members recorded as decided alone: %d, want 2", n)
	}

	// One member on an asset the requester owns: the whole group waits.
	g1, asset := h.findingOnAsset(org, "low")
	g2, _ := h.findingOnAsset(org, "low")
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, asset, requester.id)
	t.Cleanup(func() { h.removeAssetOwners(asset) })
	task2 := h.task(org, g1, g2)
	_ = json.Unmarshal([]byte(h.expect(requester, http.MethodPost, "/api/v1/remediation/tasks/"+task2+"/exception", h.acceptBodyAt(task2, 30), http.StatusCreated)), &b)
	if b.Status != "pending" || b.Tier == "single" {
		t.Fatalf("group with a member on the requester's asset: %+v", b)
	}
	if findingStatusOf(h.findingApprovalHarness, g2) != "confirmed" {
		t.Fatal("a member moved before a second person decided")
	}

	// A member without findings:approve never decides alone.
	m1, _ := h.findingOnAsset(org, "low")
	task3 := h.task(org, m1)
	if status, body := h.do(member, http.MethodPost, "/api/v1/remediation/tasks/"+task3+"/exception", h.acceptBodyAt(task3, 30)); status == http.StatusCreated {
		_ = json.Unmarshal([]byte(body), &b)
		if b.Status != "pending" {
			t.Fatalf("member without findings:approve decided alone: %+v", b)
		}
	}
	if findingStatusOf(h.findingApprovalHarness, m1) != "confirmed" {
		t.Fatal("a member without findings:approve moved a finding")
	}
}

// removeAssetOwners clears the owners a test gave an asset.
func (h *groupExceptionHarness) removeAssetOwners(assetID string) {
	_, _ = h.db.ExecContext(context.Background(), `DELETE FROM asset_owners WHERE asset_id = $1`, assetID)
}
