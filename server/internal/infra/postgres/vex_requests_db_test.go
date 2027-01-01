package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	vexapp "github.com/openctemio/openctem/server/internal/app/vex"
	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const vexReqCVE = "CVE-2032-1"

type vexReq struct {
	id, status, justification, reason, closure string
}

// request is the finding's newest request by a VEX statement.
func (f *vexFixture) request(finding shared.ID) vexReq {
	f.t.Helper()
	var r vexReq
	err := f.db.QueryRowContext(context.Background(), `SELECT id::text, status, justification, COALESCE(rejection_reason, ''), COALESCE(closure_reason, '')
		FROM finding_status_approvals WHERE finding_id = $1 AND requested_by_actor = 'vex'
		ORDER BY created_at DESC, id LIMIT 1`, finding.String()).Scan(&r.id, &r.status, &r.justification, &r.reason, &r.closure)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		f.t.Fatal(err)
	}
	return r
}

func (f *vexFixture) withdrawnNotes(finding shared.ID) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), `SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'approval_canceled'
		AND message = 'The VEX statement was withdrawn' AND changes->>'reason' = 'vex_statement_withdrawn'`, finding.String()).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *vexFixture) notAffected(svc *vexapp.Service, in vexapp.Input) string {
	f.t.Helper()
	in.VulnID, in.ProductID, in.Status = vexReqCVE, f.product, "not_affected"
	if in.Justification == "" {
		in.Justification = "vulnerable_code_not_in_execute_path"
	}
	st, _, err := svc.Create(context.Background(), f.tenant, in, auditapp.AuditContext{TenantID: f.tenant.String()})
	if err != nil {
		f.t.Fatal(err)
	}
	return st.ID.String()
}

// A deleted statement takes its waiting requests with it. A decided one stays
// as it was, one another statement backs stays and names that statement, and
// one of a scan report stands on its own.
func TestVEXRequests_WithdrawnWithTheirStatement_DB(t *testing.T) {
	f := newVEXFixture(t)
	ctx := context.Background()
	svc := vexapp.NewService(NewVEXStatementRepository(&DB{DB: f.db}), &vexScope{tenant: f.tenant}, nil, nil)
	actx := auditapp.AuditContext{TenantID: f.tenant.String()}

	waiting := f.finding(f.tenant, f.a2, f.v20, vexReqCVE, "sca", "in_progress")
	decided := f.finding(f.tenant, f.a2, f.v20, vexReqCVE, "sca", "confirmed")
	backed := f.finding(f.tenant, f.a1, f.v20, vexReqCVE, "sca", "new")
	reported := f.finding(f.tenant, f.a2, f.v20, vexReqCVE, "sca", "new")
	// The scan report asked first, in its own words.
	mustExec(t, f.db, `INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by_actor, justification, status)
		VALUES ($1, $2, 'false_positive', 'vex', $3, 'pending')`, f.tenant.String(), reported.String(),
		"VEX not_affected: component_not_present (source: x (statement "+shared.NewID().String()+"))")

	first := f.notAffected(svc, vexapp.Input{})
	mustExec(t, f.db, `UPDATE finding_status_approvals SET status = 'rejected', rejection_reason = 'we run it' WHERE finding_id = $1`, decided.String())
	second := f.notAffected(svc, vexapp.Input{AssetID: f.a1.String(), Justification: "component_not_present"})

	res, err := svc.Delete(ctx, f.tenant, first, actx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Withdrawn != 1 {
		t.Errorf("withdrawn %d requests, want 1", res.Withdrawn)
	}
	if r := f.request(waiting); r.status != "canceled" || f.withdrawnNotes(waiting) != 1 {
		t.Errorf("waiting request is %s with %d notes, want canceled with 1", r.status, f.withdrawnNotes(waiting))
	}
	if r := f.request(decided); r.status != "rejected" || r.reason != "we run it" || f.withdrawnNotes(decided) != 0 {
		t.Errorf("a decided request was touched: %+v", r)
	}
	if r := f.request(backed); r.status != "pending" || r.closure != "component_not_present" ||
		r.justification != "VEX not_affected: component_not_present (statement "+second+")" {
		t.Errorf("a backed request does not name its statement %s: %+v", second, r)
	}
	if r := f.request(reported); r.status != "pending" {
		t.Errorf("the request of a scan report is %s, want pending", r.status)
	}

	// The statement comes back: it asks again, except where a person said no.
	f.notAffected(svc, vexapp.Input{})
	if n := f.pendingRequests(waiting); n != 1 {
		t.Errorf("a new statement left %d waiting requests, want 1", n)
	}
	if n := f.pendingRequests(decided); n != 0 {
		t.Errorf("asked again %d times about what a person rejected", n)
	}
}

// An edit that no longer covers the finding or says something else, and the
// end of the statement, close the request too.
func TestVEXRequests_WithdrawnOnEditAndExpiry_DB(t *testing.T) {
	affected, old := "affected", []string{"1.0.0"}
	soon := time.Now().UTC().Add(time.Hour)
	for name, change := range map[string]func(*vexFixture, *vexapp.Service, string) error{
		"says affected": func(f *vexFixture, s *vexapp.Service, id string) error {
			_, _, err := s.Update(context.Background(), f.tenant, id, vexapp.Patch{Status: &affected}, auditapp.AuditContext{})
			return err
		},
		"other versions": func(f *vexFixture, s *vexapp.Service, id string) error {
			_, _, err := s.Update(context.Background(), f.tenant, id, vexapp.Patch{Versions: &old}, auditapp.AuditContext{})
			return err
		},
		"ended": func(_ *vexFixture, s *vexapp.Service, _ string) error {
			s.SetClock(func() time.Time { return soon.Add(time.Minute) })
			_, err := s.ExpireDue(context.Background(), 1000)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newVEXFixture(t)
			svc := vexapp.NewService(NewVEXStatementRepository(&DB{DB: f.db}), &vexScope{tenant: f.tenant}, nil, nil)
			id := f.finding(f.tenant, f.a1, f.v20, vexReqCVE, "sca", "confirmed")
			st := f.notAffected(svc, vexapp.Input{ExpiresAt: &soon})
			if n := f.pendingRequests(id); n != 1 {
				t.Fatalf("%d waiting requests before, want 1", n)
			}
			if err := change(f, svc, st); err != nil {
				t.Fatal(err)
			}
			if r := f.request(id); r.status != "canceled" || f.withdrawnNotes(id) != 1 {
				t.Errorf("request is %s with %d notes, want canceled with 1", r.status, f.withdrawnNotes(id))
			}
			f.wantStatus(id, "confirmed", "")
		})
	}
}

// Requests an earlier release left behind are closed by the daily job, in
// batches, in their own organization; decided ones and other people's stay.
func TestVEXRequests_LeftOverAreClosed_DB(t *testing.T) {
	f := newVEXFixture(t)
	ctx := context.Background()
	svc := vexapp.NewService(NewVEXStatementRepository(&DB{DB: f.db}), nil, nil, nil)
	leave := func(tenant, asset shared.ID, justification, status string, actor any) shared.ID {
		id := f.finding(tenant, asset, f.v20, vexReqCVE, "sca", "new")
		mustExec(t, f.db, `INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by_actor, justification, status)
			VALUES ($1, $2, 'false_positive', $3, $4, $5)`, tenant.String(), id.String(), actor, justification, status)
		return id
	}
	deleted := func() string { return "VEX not_affected: statement (statement " + shared.NewID().String() + ")" }
	var gone []shared.ID
	for range 5 {
		gone = append(gone, leave(f.tenant, f.a2, deleted(), "pending", "vex"))
	}
	gone = append(gone, leave(f.other, f.b1, deleted(), "pending", "vex"))
	decided := leave(f.tenant, f.a2, deleted(), "approved", "vex")
	person := leave(f.tenant, f.a2, deleted(), "pending", nil)
	backed := leave(f.tenant, f.a1, deleted(), "pending", "vex")
	// A statement about the other organization's package use must not count here.
	standing := shared.NewID()
	mustExec(t, f.db, `INSERT INTO vex_statements (id, tenant_id, vuln_id, product_id, asset_id, status, justification, origin)
		VALUES ($1, $2, $3, $4, $5, 'not_affected', 'component_not_present', 'manual')`,
		standing.String(), f.tenant.String(), vexReqCVE, f.product, f.a1.String())

	n, err := svc.WithdrawUnbackedRequests(ctx, 2)
	if err != nil || n < len(gone) {
		t.Fatalf("closed %d (%v), want at least %d", n, err, len(gone))
	}
	state := func(id shared.ID) (status, justification string) {
		if err := f.db.QueryRowContext(context.Background(), `SELECT status, justification FROM finding_status_approvals WHERE finding_id = $1`, id.String()).
			Scan(&status, &justification); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, id := range gone {
		if st, _ := state(id); st != "canceled" || f.withdrawnNotes(id) != 1 {
			t.Errorf("left-over request of %s is %s with %d notes", id, st, f.withdrawnNotes(id))
		}
	}
	if st, _ := state(decided); st != "approved" {
		t.Errorf("decided request became %s", st)
	}
	if st, _ := state(person); st != "pending" {
		t.Errorf("a person's request became %s", st)
	}
	if st, why := state(backed); st != "pending" || why != "VEX not_affected: component_not_present (statement "+standing.String()+")" {
		t.Errorf("backed request is %s: %s", st, why)
	}
}

type vexSchemes struct{ c []lc.Candidate }

func (s *vexSchemes) Candidates(context.Context, shared.ID) ([]lc.Candidate, error) { return s.c, nil }

// A statement's request on work in progress can be approved, and the finding
// becomes a false positive; the organization's lifecycle can forbid it, before
// (no request) and after (refused, the request stays).
func TestVEXRequests_ApprovedOnWorkInProgress_DB(t *testing.T) {
	f := newVEXFixture(t)
	ctx := context.Background()
	db := &DB{DB: f.db}
	schemes := &vexSchemes{}
	vuln := finding.NewVulnerabilityService(NewVulnerabilityRepository(db), NewFindingRepository(db), logger.NewNop())
	vuln.SetApprovalRepository(NewFindingApprovalRepository(db))
	vuln.SetLifecycles(schemes)
	svc := vexapp.NewService(NewVEXStatementRepository(db), &vexScope{tenant: f.tenant}, nil, nil)
	svc.SetStatusEffects(vuln)

	// A false positive is reached from untriaged and confirmed findings only.
	compiled, v := lc.Compile(lc.Spec{PersonMoves: lc.PersonMovesListedOnly, Transitions: []lc.TransitionSpec{
		{ID: "triage", Name: "Confirm", From: []string{"status:new"}, To: "status:confirmed"},
		{ID: "start", Name: "Start", From: []string{"status:confirmed"}, To: "status:in_progress"},
		{ID: "claim", Name: "Claim fix", From: []string{"status:in_progress"}, To: "status:fix_applied"},
		{ID: "resolve", Name: "Resolve", From: []string{"status:confirmed", "status:fix_applied"}, To: "status:resolved"},
		{ID: "fp", Name: "Not an issue", From: []string{"status:new", "status:confirmed"}, To: "status:false_positive"},
		{ID: "accept", Name: "Accept", From: []string{"status:confirmed"}, To: "status:accepted"},
		{ID: "back", Name: "Back", From: []string{"status:in_progress"}, To: "status:confirmed"},
		{ID: "reject", Name: "Reject fix", From: []string{"status:fix_applied"}, To: "status:in_progress"},
	}}, nil, lc.Meta{VersionID: shared.NewID(), Version: 1})
	if !v.OK() {
		t.Fatalf("spec refused: %+v", v.Errors)
	}
	forbids := []lc.Candidate{{Scheme: compiled, Default: true}}

	progress := f.finding(f.tenant, f.a1, f.v20, vexReqCVE, "sca", "in_progress")
	fixed := f.finding(f.tenant, f.a1, f.v20, vexReqCVE, "sca", "fix_applied")
	schemes.c = forbids
	st := f.notAffected(svc, vexapp.Input{})
	if n := f.pendingRequests(progress) + f.pendingRequests(fixed); n != 0 {
		t.Errorf("%d requests nobody could approve were made", n)
	}
	if _, _, sid := f.state(progress); sid == nil || *sid != st {
		t.Errorf("the statement is not noted on the finding: %v", sid)
	}
	if _, err := svc.Delete(ctx, f.tenant, st, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	schemes.c = nil
	f.notAffected(svc, vexapp.Input{})

	// Two people: a statement's request needs one more than the tier.
	approvers := []shared.ID{f.user}
	for range 2 {
		u := seedGroupsUser(ctx, t, f.db, "vex-"+shared.NewID().String()[:8]+".test")
		addTenantMember(ctx, t, f.db, f.tenant, u)
		approvers = append(approvers, u)
	}
	vuln.SetApprovalNotifier(riskApprovers(approvers), nil, nil, "")
	approve := func(id shared.ID) error {
		var last error
		for _, u := range approvers {
			_, last = vuln.ApproveStatus(ctx, finding.ApproveStatusInput{TenantID: f.tenant.String(), ApprovalID: f.request(id).id, ApprovedBy: u.String()})
			if last != nil || f.request(id).status == string(vulnerability.ApprovalStatusApproved) {
				return last
			}
		}
		return last
	}
	schemes.c = forbids
	if err := approve(progress); !errors.Is(err, finding.ErrLifecycleMove) {
		t.Errorf("want the organization's refusal, got %v", err)
	}
	if r := f.request(progress); r.status != "pending" {
		t.Errorf("the refused request is %s, want pending", r.status)
	}
	schemes.c = nil
	for _, id := range []shared.ID{progress, fixed} {
		if err := approve(id); err != nil {
			t.Fatalf("approve: %v", err)
		}
		f.wantStatus(id, "false_positive", string(vulnerability.VerificationSecurityReview))
	}
}
