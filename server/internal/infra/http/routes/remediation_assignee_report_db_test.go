package routes

// The person a remediation task is assigned to reports the fix without the
// right to manage tasks (docs/rfcs/RFC-098-remediation-tasks.md §8): the task
// assignee or a current member of its team, never an API key, and nothing
// else about the task. One exception over the task may be asked for with
// findings:request.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type assigneeReportHarness struct {
	*campaignTasksHarness
	vuln *finding.VulnerabilityService
}

func newAssigneeReportHarness(t *testing.T) *assigneeReportHarness {
	t.Helper()
	h := &assigneeReportHarness{campaignTasksHarness: newCampaignTasksHarness(t)}
	db := &postgres.DB{DB: h.db}
	log := logger.NewNop()
	findingRepo := postgres.NewFindingRepository(db)
	accessRepo := postgres.NewAccessControlRepository(db)
	vuln := finding.NewVulnerabilityService(postgres.NewVulnerabilityRepository(db), findingRepo, log)
	vuln.SetAccessControlRepository(accessRepo)
	vuln.SetDataScope(h.cenforcer)
	actions := finding.NewFindingActionsService(findingRepo, accessRepo, nil, postgres.NewAssetRepository(db), nil, h.db, log)
	actions.SetDataScope(h.cenforcer)
	vuln.SetFixApplierCheck(actions.FixAppliers)
	actions.SetConfirmerNames(vuln.ConfirmerNames)
	vuln.SetApprovalRepository(postgres.NewFindingApprovalRepository(db))
	h.vuln = vuln
	h.taskService.SetFixClaimer(vuln, nil)
	h.taskService.SetExceptionRequester(vuln)
	h.taskService.SetAuditLogger(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	// A developer: reads tasks, may report a fix, manages nothing.
	h.perms = append(append([]string{}, dsMemberPerms...), permission.RemediationRead.String(), permission.FindingsFixApply.String())
	t.Cleanup(func() {
		ctx := context.Background()
		for _, q := range []string{
			`DELETE FROM finding_status_approvals WHERE tenant_id = $1`,
			`DELETE FROM approval_batches WHERE tenant_id = $1`,
		} {
			_, _ = h.db.ExecContext(ctx, q, h.tenant.String())
		}
	})
	return h
}

func (h *assigneeReportHarness) assign(task shared.ID, user, group *shared.ID) {
	h.exec(`UPDATE remediation_tasks SET assignee_user_id = $2, assignee_group_id = $3 WHERE id = $1`,
		task.String(), idOrNil(user), idOrNil(group))
}

func (h *assigneeReportHarness) report(user, task shared.ID) (int, map[string]any) {
	h.t.Helper()
	version := 1
	_ = h.db.QueryRowContext(context.Background(), `SELECT version FROM remediation_tasks WHERE id = $1`, task.String()).Scan(&version)
	return h.call(user, false, http.MethodPost, "/api/v1/remediation/tasks/"+task.String()+"/resolve",
		map[string]any{"version": version, "note": "patched the library"})
}

func (h *assigneeReportHarness) statusOf(id shared.ID) string {
	h.t.Helper()
	var s string
	if err := h.db.QueryRowContext(context.Background(), `SELECT status FROM findings WHERE id = $1`, id.String()).Scan(&s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *assigneeReportHarness) count(q string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *assigneeReportHarness) claimAudits(task shared.ID) int {
	return h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2`, h.tenant.String(), task.String())
}

func (h *assigneeReportHarness) canMarkFixed(user, task shared.ID) bool {
	h.t.Helper()
	status, body := h.call(user, false, http.MethodGet, "/api/v1/remediation/tasks/"+task.String(), nil)
	if status != http.StatusOK {
		h.t.Fatalf("get task = %d %v", status, body)
	}
	v, _ := body["can_mark_fixed"].(bool)
	return v
}

// confirmed is a finding of asset A that a fix can be reported on.
func (h *assigneeReportHarness) confirmed() shared.ID {
	f := h.finding(h.assetA)
	h.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f.String())
	return f
}

// confirmEntries are the timeline entries that confirm f.
func (h *assigneeReportHarness) confirmEntries(f shared.ID) int {
	return h.count(`SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' = 'confirmed'`, f.String())
}

// owns makes memberA the owner of asset A, so only the task rule is left to
// refuse them.
func (h *assigneeReportHarness) owns() {
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type, assignment_source) VALUES ($1, $2, 'primary', 'manual')`,
		h.assetA.String(), h.memberA.String())
}

func TestRemediationAssigneeReportsTheFix_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	f := h.confirmed()
	mine := h.task("ar-mine", f)
	h.assign(mine, &h.memberA, nil)

	if !h.canMarkFixed(h.memberA, mine) {
		t.Error("can_mark_fixed = false for the assignee")
	}
	status, body := h.report(h.memberA, mine)
	if status != http.StatusOK || body["updated"] != float64(1) {
		t.Fatalf("assignee report = %d %v, want 200 with 1 updated", status, body)
	}
	if got := h.statusOf(f); got != "fix_applied" {
		t.Errorf("finding = %s, want fix_applied (the legal steps)", got)
	}
	// Reporting is the only thing: no other change of the task.
	if status, body := h.call(h.memberA, false, http.MethodPatch, "/api/v1/remediation/tasks/"+mine.String(),
		map[string]any{"version": 2, "title": "renamed"}); status != http.StatusForbidden {
		t.Errorf("assignee PATCH = %d %v, want 403", status, body)
	}
}

func TestRemediationSomeoneElseCannotReportTheFix_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	f := h.finding(h.assetA)
	task := h.task("ar-theirs", f)
	h.owns()

	if h.canMarkFixed(h.memberA, task) {
		t.Error("can_mark_fixed = true for a task assigned to nobody")
	}
	if status, body := h.report(h.memberA, task); status != http.StatusForbidden {
		t.Fatalf("report on a task not assigned to the caller = %d %v, want 403", status, body)
	}
	if got := h.statusOf(f); got != "new" {
		t.Errorf("finding = %s, want new", got)
	}
	if n := h.claimAudits(task); n != 0 {
		t.Errorf("%d audit entries for a refused report, want none", n)
	}
	// Another organization's task, or one that does not exist: not found.
	if status, body := h.report(h.memberA, shared.NewID()); status != http.StatusNotFound {
		t.Errorf("unknown task = %d %v, want 404", status, body)
	}
}

func TestRemediationTeamMemberReportsTheFix_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	group := shared.NewID()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'ar team', $3)`,
		group.String(), h.tenant.String(), "ar-"+group.String())
	h.exec(`INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'member')`, group.String(), h.memberA.String())
	f1, f2 := h.confirmed(), h.confirmed()
	first, second := h.task("ar-team-1", f1), h.task("ar-team-2", f2)
	h.assign(first, nil, &group)
	h.assign(second, nil, &group)

	if status, body := h.report(h.memberA, first); status != http.StatusOK || body["updated"] != float64(1) {
		t.Fatalf("team member report = %d %v, want 200 with 1 updated", status, body)
	}
	h.exec(`DELETE FROM group_members WHERE group_id = $1 AND user_id = $2`, group.String(), h.memberA.String())
	if status, body := h.report(h.memberA, second); status != http.StatusForbidden {
		t.Fatalf("report after leaving the team = %d %v, want 403", status, body)
	}
	if got := h.statusOf(f2); got != "confirmed" {
		t.Errorf("finding = %s, want confirmed", got)
	}
}

func TestRemediationExpiredTeamMemberCannotReportTheFix_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	group := shared.NewID()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'ar past team', $3)`,
		group.String(), h.tenant.String(), "ar-past-"+group.String())
	h.exec(`INSERT INTO group_members (group_id, user_id, role, expires_at) VALUES ($1, $2, 'member', now() - interval '1 day')`,
		group.String(), h.memberA.String())
	f := h.confirmed()
	task := h.task("ar-expired", f)
	h.assign(task, nil, &group)
	h.owns()

	if h.canMarkFixed(h.memberA, task) {
		t.Error("can_mark_fixed = true for an expired team member")
	}
	if status, body := h.report(h.memberA, task); status != http.StatusForbidden {
		t.Fatalf("report by an expired team member = %d %v, want 403", status, body)
	}
	if got := h.statusOf(f); got != "confirmed" {
		t.Errorf("finding = %s, want confirmed", got)
	}
}

func TestRemediationAssigneeReportNeedsEveryFindingInScope_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	f := h.finding(h.assetA)
	task := h.task("ar-partly", f)
	h.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		VALUES ($1, $2, $3, 'primary', 'manual')`, h.tenant.String(), task.String(), h.finding(h.assetB).String())
	h.exec(`UPDATE remediation_tasks SET member_count = 2, open_count = 2 WHERE id = $1`, task.String())
	h.assign(task, &h.memberA, nil)
	// Holding the task opens its findings, never an asset hidden from the
	// person (here: of a private program they are not in).
	program := shared.NewID()
	h.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility) VALUES ($1, $2, 'ar-p', repeat('a', 64), 'private')`,
		program.String(), h.tenant.String())
	h.exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, h.assetB.String())
	h.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		h.tenant.String(), h.assetB.String(), program.String())
	if h.canMarkFixed(h.memberA, task) {
		t.Error("can_mark_fixed = true with a finding outside the caller's scope")
	}
	if status, body := h.report(h.memberA, task); status == http.StatusOK {
		t.Fatalf("report with a hidden finding = %d %v, want a refusal", status, body)
	}
	if got := h.statusOf(f); got != "new" {
		t.Errorf("finding = %s, want new", got)
	}
}

// A report that changes nothing leaves no "reported fixed" entry.
func TestRemediationReportThatChangesNothingLeavesNoEvent_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	f := h.finding(h.assetA)
	task := h.task("ar-noop", f)
	h.assign(task, &h.memberA, nil)
	// Open by the task's count, already decided by the time it is written.
	h.exec(`UPDATE findings SET status = 'fix_applied' WHERE id = $1`, f.String())
	before := h.count(`SELECT count(*) FROM remediation_task_events WHERE task_id = $1`, task.String())
	status, body := h.report(h.memberA, task)
	if status != http.StatusOK || body["updated"] != float64(0) {
		t.Fatalf("report = %d %v, want 200 with 0 updated", status, body)
	}
	if after := h.count(`SELECT count(*) FROM remediation_task_events WHERE task_id = $1`, task.String()); after != before {
		t.Errorf("timeline entries went from %d to %d on a report that changed nothing", before, after)
	}
}

// The right to report is read again by the statement that writes the finding:
// a reassignment between the check and the write moves nothing.
func TestRemediationReportIsGuardedByTheWrite_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	f := h.confirmed()
	task := h.task("ar-guard", f)
	h.owns()
	res, err := h.vuln.BulkUpdateFindingsStatus(context.Background(), h.tenant.String(), finding.BulkUpdateStatusInput{
		FindingIDs: []string{f.String()}, Status: "fix_applied", Resolution: "patched", ActorID: h.memberA.String(),
		HasFixApplyPermission: true, WalkToFixApplied: true,
		Reporter: &finding.TaskReporter{TaskID: task, UserID: h.memberA},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 0 || h.statusOf(f) != "confirmed" {
		t.Errorf("updated = %d, finding = %s: someone who is not the assignee moved it", res.Updated, h.statusOf(f))
	}
}

// A fix report never confirms: new findings stay new, the others are
// reported, and the answer says who can confirm the rest.
func TestRemediationFixReportNeverConfirms_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	h.exec(`UPDATE users SET name = 'Lead Reviewer' WHERE id = $1`, h.owner.String())
	fNew, fConfirmed := h.finding(h.assetA), h.confirmed()
	task := h.task("ar-mixed", fNew)
	h.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		VALUES ($1, $2, $3, 'primary', 'manual')`, h.tenant.String(), task.String(), fConfirmed.String())
	h.assign(task, &h.memberA, nil)

	status, body := h.report(h.memberA, task)
	if status != http.StatusOK || body["updated"] != float64(1) || body["waiting_confirmation"] != float64(1) ||
		body["skipped"] != float64(0) || body["failed"] != float64(0) {
		t.Fatalf("report = %d %v, want 1 updated and 1 waiting", status, body)
	}
	names, _ := body["confirmers"].([]any)
	if !slices.Contains(names, any("Lead Reviewer")) {
		t.Errorf("confirmers = %v, want the administrator by name", names)
	}
	if strings.Contains(fmt.Sprint(body["confirmers"]), "@") {
		t.Errorf("confirmers = %v, want names only", names)
	}
	if got := h.statusOf(fNew); got != "new" {
		t.Errorf("new finding = %s, want new", got)
	}
	if n := h.confirmEntries(fNew); n != 0 {
		t.Errorf("%d confirmation entries, want none", n)
	}
	if got := h.statusOf(fConfirmed); got != "fix_applied" {
		t.Errorf("confirmed finding = %s, want fix_applied", got)
	}
}

// The roles that fix pass the route's gate. Only the role that manages tasks
// reports a task that is not theirs.
func TestRemediationResolveByFixingRole_DB(t *testing.T) {
	perms := func(list []permission.Permission) []string {
		out := make([]string, len(list))
		for i, p := range list {
			out[i] = p.String()
		}
		return out
	}
	system := func(slug string) []string {
		for _, r := range permission.SystemRoles() {
			if r.Slug == slug {
				return perms(r.Permissions)
			}
		}
		t.Fatalf("no system role %s", slug)
		return nil
	}
	owner, ok := permission.RoleTemplateByID("remediation-owner")
	if !ok {
		t.Fatal("no template remediation-owner")
	}
	for _, role := range []struct {
		name    string
		perms   []string
		manages bool
	}{
		{"remediator", system(rolekey.Remediator), false},
		{"remediation lead", system(rolekey.RemediationLead), true},
		{"remediation-owner", perms(owner.Permissions), false},
	} {
		t.Run(role.name, func(t *testing.T) {
			h := newAssigneeReportHarness(t)
			h.perms = role.perms
			h.owns()
			theirs, mine := h.confirmed(), h.confirmed()
			other, own := h.task("fr-theirs", theirs), h.task("fr-mine", mine)
			h.assign(own, &h.memberA, nil)

			want, wantStatus := http.StatusForbidden, "confirmed"
			if role.manages {
				want, wantStatus = http.StatusOK, "fix_applied"
			}
			if status, body := h.report(h.memberA, other); status != want {
				t.Errorf("report on another's task = %d %v, want %d", status, body, want)
			}
			if got := h.statusOf(theirs); got != wantStatus {
				t.Errorf("another's finding = %s, want %s", got, wantStatus)
			}
			if status, body := h.report(h.memberA, own); status != http.StatusOK || body["updated"] != float64(1) {
				t.Errorf("report on own task = %d %v, want 200 with 1 updated", status, body)
			}
		})
	}
}

func exceptionBody(extra map[string]any) map[string]any {
	b := map[string]any{"version": 1, "requested_status": "accepted", "closure_reason": "risk_accepted",
		"justification": "no maintenance window until next quarter for this fleet of hosts",
		"expires_at":    time.Now().UTC().Add(20 * 24 * time.Hour).Format(time.RFC3339)}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func TestRemediationTaskExceptionWithRequestRight_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	h.perms = []string{permission.AssetsRead.String(), permission.FindingsRead.String(),
		permission.RemediationRead.String(), permission.RemediationWrite.String(), permission.FindingsRequest.String()}
	f := h.finding(h.assetA)
	h.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f.String())
	task := h.task("ar-exception", f)
	path := "/api/v1/remediation/tasks/" + task.String() + "/exception"

	if status, out := h.call(h.memberA, false, http.MethodPost, path+"/preview", exceptionBody(nil)); status != http.StatusOK || out["included"] != float64(1) {
		t.Fatalf("preview with findings:request = %d %v", status, out)
	}
	if status, out := h.call(h.memberA, false, http.MethodPost, path, exceptionBody(map[string]any{"approved": true})); status != http.StatusForbidden {
		t.Fatalf("approved:true without findings:approve = %d %v, want 403", status, out)
	}
	if status, out := h.call(h.memberA, false, http.MethodPost, path, exceptionBody(nil)); status != http.StatusCreated || out["status"] != "pending" {
		t.Fatalf("request with findings:request = %d %v, want 201 pending", status, out)
	}
	h.perms = slices.DeleteFunc(h.perms, func(p string) bool { return p == permission.FindingsRequest.String() })
	if status, out := h.call(h.memberA, false, http.MethodPost, path+"/preview", exceptionBody(nil)); status != http.StatusForbidden {
		t.Errorf("preview with neither right = %d %v, want 403", status, out)
	}
}

// A task whose findings are all still new says so.
func TestRemediationTaskExceptionOnNewFindingsSaysWhy_DB(t *testing.T) {
	h := newAssigneeReportHarness(t)
	h.perms = append(h.perms, permission.RemediationWrite.String())
	task := h.task("ar-new", h.finding(h.assetA))
	for i := 0; i < 2; i++ {
		h.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
			VALUES ($1, $2, $3, 'primary', 'manual')`, h.tenant.String(), task.String(), h.finding(h.assetA).String())
	}
	path := "/api/v1/remediation/tasks/" + task.String() + "/exception"
	status, out := h.call(h.memberA, false, http.MethodPost, path+"/preview", exceptionBody(nil))
	if status != http.StatusOK || out["included"] != float64(0) {
		t.Fatalf("preview = %d %v", status, out)
	}
	members, _ := out["members"].([]any)
	for _, m := range members {
		if got := m.(map[string]any)["skipped"]; got != "still_new" {
			t.Errorf("skipped = %v, want still_new", got)
		}
	}
	status, out = h.call(h.memberA, false, http.MethodPost, path, exceptionBody(nil))
	want := fmt.Sprintf("%d finding(s) are still new", 3)
	if status != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), want) {
		t.Errorf("request = %d %v, want 400 naming %q", status, out, want)
	}
}
