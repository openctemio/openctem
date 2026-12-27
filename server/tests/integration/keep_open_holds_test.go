package integration

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// keepOpen is a person who answers what is offered for a finding with "Keep
// open", as the page does.
type keepOpen struct {
	db     *postgres.DB
	org    shared.ID
	person shared.ID
	svc    *finding.VulnerabilityService
}

func newKeepOpen(t *testing.T, db *postgres.DB, org shared.ID) *keepOpen {
	t.Helper()
	k := &keepOpen{db: db, org: org, person: shared.NewID(), svc: finding.NewVulnerabilityService(nil, postgres.NewFindingRepository(db), logger.NewNop())}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Reviewer')`, k.person.String(), "keep-"+k.person.String()+"@example.com"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, k.person.String())
	})
	return k
}

func (k *keepOpen) offered(t *testing.T) map[string]string {
	t.Helper()
	res, err := k.svc.ListClosureProposals(t.Context(), k.org.String(), pagination.New(1, 100))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, it := range res.Data {
		var rule string
		if err := k.db.QueryRowContext(t.Context(), `SELECT rule_id FROM findings WHERE id = $1`, it.FindingID.String()).Scan(&rule); err != nil {
			t.Fatal(err)
		}
		out[rule] = it.ID.String()
	}
	return out
}

func (k *keepOpen) decide(t *testing.T, rule string) {
	t.Helper()
	id := k.offered(t)[rule]
	res, err := k.svc.DecideClosureProposals(t.Context(), finding.DecideClosureInput{TenantID: k.org.String(), ActorID: k.person.String(),
		ActorName: "Reviewer", ProposalIDs: []string{id}, Decision: finding.ClosureDecisionDismiss, Reason: "still_present_manual_check"})
	if err != nil || len(res.Applied) != 1 {
		t.Fatalf("keep open %s: %+v, %v", rule, res, err)
	}
}

// is checks the finding's status and, for a repository, its row on the branch.
func (k *keepOpen) is(t *testing.T, when, rule, status string, open bool) {
	t.Helper()
	var got, branch string
	if err := k.db.QueryRowContext(t.Context(), `SELECT f.status, COALESCE(o.status, '')
		FROM findings f LEFT JOIN finding_branch_occurrences o ON o.finding_id = f.id AND o.branch_id = f.branch_id
		WHERE f.tenant_id = $1 AND f.rule_id = $2`, k.org.String(), rule).Scan(&got, &branch); err != nil {
		t.Fatal(err)
	}
	if got != status {
		t.Errorf("%s: %s is %s, want %s", when, rule, got, status)
	}
	if branch != "" && (branch == "open") != open {
		t.Errorf("%s: the branch counts %s as %s", when, rule, branch)
	}
}

func (k *keepOpen) entries(t *testing.T, rule string) (n int) {
	t.Helper()
	if err := k.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities a JOIN findings f ON f.id = a.finding_id
		WHERE f.tenant_id = $1 AND f.rule_id = $2`, k.org.String(), rule).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// "Keep open" of a repository finding holds through any number of runs that do
// not find it, and ends when a run finds it again.
func TestKeepOpenHolds_CIRuns(t *testing.T) {
	r := newCIRuleRig(t)
	r.ing.SetClosureSettings(reviewClosing{})
	k := newKeepOpen(t, r.db, r.tenant)
	tool := toolWith("1.0.0", rulesA)
	gone := ciFinding("Gone", "go.gone", "medium", ctis.FindingTypeVulnerability, "gone.go", 3)
	stays := ciFinding("Stays", "go.stays", "medium", ctis.FindingTypeVulnerability, "stays.go", 3)
	r.scan(t, "main", tool, gone, stays)
	r.scan(t, "main", tool, stays)
	k.decide(t, "go.gone")
	k.is(t, "kept open", "go.gone", "new", true)
	before := k.entries(t, "go.gone")
	for i := range 3 {
		r.scan(t, "main", tool, stays)
		when := fmt.Sprintf("run %d after it", i+1)
		k.is(t, when, "go.gone", "new", true)
		if n := len(k.offered(t)); n != 0 {
			t.Errorf("%s: offered again (%d)", when, n)
		}
	}
	if n := k.entries(t, "go.gone"); n != before {
		t.Errorf("the runs wrote %d timeline entries", n-before)
	}

	// The same without review: nothing closes it either.
	r.ing.SetClosureSettings(autoClosing{})
	r.scan(t, "main", tool, stays)
	k.is(t, "closing by itself", "go.gone", "new", true)

	r.scan(t, "main", tool, gone, stays)
	r.scan(t, "main", tool, stays)
	k.is(t, "found again, then gone", "go.gone", "resolved", false)
}

// A run in which most findings vanish is held for a person; what a person
// keeps open is not one of the vanished.
func TestKeepOpenHolds_SafetyStopDoesNotCountIt(t *testing.T) {
	const all, kept = 120, 30
	r := newCIRuleRig(t)
	r.ing.SetClosureSettings(autoClosing{})
	tool := toolWith("1.0.0", rulesA)
	stays := ciFinding("Stays", "go.stays", "medium", ctis.FindingTypeVulnerability, "stays.go", 3)
	findings := []ctis.Finding{stays}
	for i := range all {
		rule := fmt.Sprintf("go.rule-%03d", i)
		findings = append(findings, ciFinding("Weak check "+rule, rule, "medium", ctis.FindingTypeVulnerability, fmt.Sprintf("pkg/f%03d.go", i), 7))
	}
	r.scan(t, "main", tool, findings...)
	if _, err := r.db.ExecContext(t.Context(), `UPDATE findings SET kept_open_evidence_at = NOW() WHERE tenant_id = $1 AND rule_id < $2 AND rule_id LIKE 'go.rule-%'`,
		r.tenant.String(), fmt.Sprintf("go.rule-%03d", kept)); err != nil {
		t.Fatal(err)
	}
	r.scan(t, "main", tool, stays)
	var open, closed int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FILTER (WHERE status = 'new'), count(*) FILTER (WHERE status = 'resolved')
		FROM findings WHERE tenant_id = $1 AND rule_id LIKE 'go.rule-%'`, r.tenant.String()).Scan(&open, &closed); err != nil {
		t.Fatal(err)
	}
	if open != kept || closed != all-kept {
		t.Errorf("%d open and %d closed, want %d kept open and %d closed", open, closed, kept, all-kept)
	}
}

// The same for a full scan of a repository.
func TestKeepOpenHolds_Scans(t *testing.T) {
	rr := newRepoRun(t)
	rr.r.svc.SetClosureSettings(reviewClosing{})
	rr.baseline("")
	k := newKeepOpen(t, &postgres.DB{DB: rr.r.db}, rr.tn.tenant)
	next := func() {
		cmd := rr.r.runCommand(rr.tn, "semgrep", "", "completed", 0)
		rr.send(cmd, "a")
		rr.r.svc.EvaluateCommandCoverage(context.Background(), rr.tn.tenant, cmd)
	}
	next()
	k.decide(t, "gone")
	k.is(t, "kept open", "gone", "new", true)
	for range 2 {
		next()
		k.is(t, "a later scan", "gone", "new", true)
		if n := len(k.offered(t)); n != 0 {
			t.Errorf("offered again (%d)", n)
		}
	}
	rr.r.svc.SetClosureSettings(autoClosing{})
	next()
	k.is(t, "closing by itself", "gone", "new", true)
}
