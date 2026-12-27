package integration

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A CI run in which most findings of a tool vanish closes nothing: a person
// decides in Ready to close. The whole way, from the uploads to the decision:
// the findings of the default branch are listed there and close on a confirm,
// on the finding and on its branch.
func TestHeldCIRunIsDecidedInReadyToClose(t *testing.T) {
	const gone = 120
	r := newCIRuleRig(t)
	ctx := context.Background()
	tool := toolWith("1.0.0", rulesA)
	rule := func(i int) string { return fmt.Sprintf("go.rule-%03d", i) }
	bug := func(i int) ctis.Finding {
		return ciFinding("Weak check "+rule(i), rule(i), "medium", ctis.FindingTypeVulnerability, fmt.Sprintf("pkg/f%03d.go", i), 7)
	}
	stays := ciFinding("Stays", "go.stays", "medium", ctis.FindingTypeVulnerability, "stays.go", 3)
	side := ciFinding("Side branch only", "go.side", "medium", ctis.FindingTypeVulnerability, "side.go", 3)

	str := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := r.db.QueryRowContext(ctx, q, args...).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	person := shared.NewID()
	if _, err := r.db.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'reviewer')`, person.String(), "held-"+person.String()+"@example.com"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = r.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, person.String())
	})
	caller := datascope.Caller{IsAdmin: true, UserID: person.String()}
	svc := finding.NewVulnerabilityService(nil, postgres.NewFindingRepository(r.db), logger.NewNop())
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(r.db), func(context.Context) datascope.Caller { return caller }, logger.NewNop()))
	// listed is Ready to close as the caller reads it, by rule, and its badge.
	listed := func(tenant shared.ID) map[string]string {
		t.Helper()
		out := map[string]string{}
		for page := 1; ; page++ {
			res, err := svc.ListClosureProposals(ctx, tenant.String(), pagination.New(page, 100))
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range res.Data {
				if it.Evidence["held"] != true {
					t.Fatalf("a proposal of the held run does not say so: %v", it.Evidence)
				}
				out[str(`SELECT rule_id FROM findings WHERE id = $1`, it.FindingID.String())] = it.ID.String()
			}
			if len(res.Data) == 0 || int64(len(out)) >= res.Total {
				break
			}
		}
		if n, err := svc.CountClosureProposals(ctx, tenant.String()); err != nil || n != len(out) {
			t.Fatalf("badge = %d, %v; the list has %d", n, err, len(out))
		}
		return out
	}
	decide := func(kind finding.ClosureDecisionKind, reason string, ids ...string) (applied, skipped int) {
		t.Helper()
		res, err := svc.DecideClosureProposals(ctx, finding.DecideClosureInput{TenantID: r.tenant.String(), ActorID: person.String(),
			ActorName: "reviewer", ProposalIDs: ids, Decision: kind, Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Applied), len(res.Skipped)
	}
	// open is what the findings list and the branch say is open on main.
	open := func() (list, branch int) {
		t.Helper()
		if err := r.db.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM findings f WHERE f.asset_id = b.repository_id AND f.branch_id = b.id AND is_open_finding_status(f.status)),
				b.findings_total
			FROM repository_branches b JOIN assets a ON a.id = b.repository_id
			WHERE a.tenant_id = $1 AND b.name = 'main'`, r.tenant.String()).Scan(&list, &branch); err != nil {
			t.Fatal(err)
		}
		return list, branch
	}

	first := make([]ctis.Finding, 0, gone+2)
	for i := range gone {
		first = append(first, bug(i))
	}
	first = append(first, stays)
	r.scan(t, "main", tool, first...)
	r.scan(t, "feature/x", tool, append(first, side)...)
	r.scan(t, "main", tool, first...)
	if l, b := open(); l != gone+1 || b != gone+1 {
		t.Fatalf("before: list %d, branch %d, want %d", l, b, gone+1)
	}

	// Everything but one is gone: the run is held.
	r.scan(t, "main", tool, stays)
	if n := str(`SELECT count(*) FROM finding_closure_proposals WHERE tenant_id = $1 AND state = 'pending'`, r.tenant.String()); n != fmt.Sprint(gone) {
		t.Fatalf("%s proposals recorded, want %d", n, gone)
	}
	l, b := open()
	t.Logf("held, nobody decided: list %d open, branch %d open", l, b)
	if l != gone+1 {
		t.Fatalf("a held run closed findings: %d open", l)
	}

	props := listed(r.tenant)
	if len(props) != gone {
		t.Fatalf("Ready to close lists %d findings, want %d", len(props), gone)
	}
	if _, ok := props["go.side"]; ok {
		t.Fatal("Ready to close lists a finding of a side branch")
	}
	if n := len(listed(r.other)); n != 0 {
		t.Fatalf("another organization sees %d", n)
	}
	caller = datascope.Caller{UserID: person.String()}
	if n := len(listed(r.tenant)); n != 0 {
		t.Fatalf("a member without the repository sees %d", n)
	}
	if a, _ := decide(finding.ClosureDecisionConfirm, "", props[rule(0)]); a != 0 {
		t.Fatal("a member without the repository confirmed")
	}
	caller = datascope.Caller{IsAdmin: true, UserID: person.String()}

	// Reported again after the hold: no longer offered, and a confirm with
	// the old id closes nothing.
	r.scan(t, "main", tool, stays, bug(1))
	if now := listed(r.tenant); now[rule(1)] != "" {
		t.Fatal("a finding seen again is still offered")
	}
	if s := str(`SELECT state || '/' || reason FROM finding_closure_proposals WHERE id = $1`, props[rule(1)]); s != "canceled/seen_again" {
		t.Fatalf("the proposal of a finding seen again is %s", s)
	}
	if a, s := decide(finding.ClosureDecisionConfirm, "", props[rule(1)]); a != 0 || s != 1 {
		t.Fatalf("confirm of a finding seen again: applied %d, skipped %d", a, s)
	}

	// Kept open by a person.
	if a, _ := decide(finding.ClosureDecisionDismiss, "still_present_manual_check", props[rule(2)]); a != 1 {
		t.Fatal("the dismissal was not applied")
	}
	if s := str(`SELECT status FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), rule(2)); s != "new" {
		t.Fatalf("a finding a person kept is %s", s)
	}

	ids := make([]string, 0, gone)
	for _, id := range listed(r.tenant) {
		ids = append(ids, id)
	}
	if a, s := decide(finding.ClosureDecisionConfirm, "", ids...); a != gone-2 || s != 0 {
		t.Fatalf("confirm: applied %d, skipped %d, want %d and 0", a, s, gone-2)
	}
	if n := len(listed(r.tenant)); n != 0 {
		t.Fatalf("%d left after the decision", n)
	}
	for i := 3; i < gone; i++ {
		if s, o := str(`SELECT status || '/' || COALESCE(resolved_by::text, '') FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), rule(i)),
			occurrenceOf(t, r.db, r.tenant, rule(i), "main"); s != "resolved/"+person.String() || o != "auto_fixed" {
			t.Fatalf("%s: finding %s, on main %s", rule(i), s, o)
		}
	}
	// Left open: the one that stays, the one seen again and the one kept.
	l, b = open()
	t.Logf("%d confirmed, 1 kept open by a person: list %d open, branch %d open", gone-2, l, b)
	if l != 3 {
		t.Fatalf("%d open after the decision, want 3", l)
	}

	// The next clean run.
	r.scan(t, "main", tool, stays, bug(1))
	l, b = open()
	res, err := svc.ListClosureProposals(ctx, r.tenant.String(), pagination.New(1, 100))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("next run: list %d open, branch %d open, offered again %d", l, b, res.Total)
}
