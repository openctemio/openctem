package integration

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// proposalsOf counts the finding's proposals: waiting, and withdrawn because
// its branch was not the default one.
func proposalsOf(t *testing.T, db *postgres.DB, finding string) (pending, withdrawn int) {
	t.Helper()
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FILTER (WHERE state = 'pending'),
			count(*) FILTER (WHERE state = 'canceled' AND reason = 'not_default_branch')
		FROM finding_closure_proposals WHERE finding_id = $1`, finding).Scan(&pending, &withdrawn); err != nil {
		t.Fatal(err)
	}
	return pending, withdrawn
}

// A proposal withdrawn because the repository had no default branch is not
// the last word: once a person names the branch, the next CI run or scan that
// does not find it proposes the closing again.
func TestClosureProposal_ReturnsOnceADefaultBranchIsNamed(t *testing.T) {
	check := func(t *testing.T, db *postgres.DB, tenant shared.ID, rule string, again func()) {
		t.Helper()
		ctx := t.Context()
		var finding, repoID, branchID string
		if err := db.QueryRowContext(ctx, `SELECT id, asset_id, branch_id FROM findings WHERE tenant_id = $1 AND rule_id = $2`, tenant.String(), rule).
			Scan(&finding, &repoID, &branchID); err != nil {
			t.Fatal(err)
		}
		findings := postgres.NewFindingRepository(db)
		listed := func(when string, want int) {
			t.Helper()
			if n, err := findings.CountClosureProposals(ctx, tenant, nil); err != nil || n != want {
				t.Fatalf("%s: Ready to close lists %d, %v; want %d", when, n, err, want)
			}
			var status string
			if err := db.QueryRowContext(ctx, `SELECT status FROM findings WHERE id = $1`, finding).Scan(&status); err != nil || status != "new" {
				t.Fatalf("%s: the finding is %q (%v)", when, status, err)
			}
		}
		listed("proposed", 1)

		if _, err := db.ExecContext(ctx, `UPDATE repository_branches SET is_default = false, default_source = NULL WHERE repository_id = $1`, repoID); err != nil {
			t.Fatal(err)
		}
		if n, err := findings.CancelStaleClosureProposals(ctx, tenant); err != nil || n != 1 {
			t.Fatalf("withdrawn %d, %v; want 1", n, err)
		}
		if p, w := proposalsOf(t, db, finding); p != 0 || w != 1 {
			t.Fatalf("no default branch: %d waiting, %d withdrawn", p, w)
		}
		listed("no default branch", 0)

		if _, err := asset.NewBranchService(postgres.NewBranchRepository(db), logger.NewNop()).SetDefaultBranch(ctx, branchID, repoID); err != nil {
			t.Fatal(err)
		}
		again()
		if p, w := proposalsOf(t, db, finding); p != 1 || w != 1 {
			t.Fatalf("after the next run: %d waiting, %d withdrawn, want 1 and 1", p, w)
		}
		listed("after the next run", 1)
	}

	t.Run("CI run", func(t *testing.T) {
		r := newCIRuleRig(t)
		tool := toolWith("1.0.0", rulesA)
		gone := ciFinding("Gone", "go.gone", "critical", ctis.FindingTypeVulnerability, "gone.go", 3)
		stays := ciFinding("Stays", "go.stays", "medium", ctis.FindingTypeVulnerability, "stays.go", 3)
		r.scan(t, "main", tool, gone, stays)
		r.scan(t, "main", tool, stays)
		check(t, r.db, r.tenant, "go.gone", func() { r.scan(t, "main", tool, stays) })
	})

	t.Run("scan", func(t *testing.T) {
		rr := newRepoRun(t)
		rr.baseline("")
		if _, err := rr.r.db.ExecContext(t.Context(), `UPDATE findings SET severity = 'critical' WHERE tenant_id = $1 AND rule_id = 'gone'`, rr.tn.tenant.String()); err != nil {
			t.Fatal(err)
		}
		next := func() {
			cmd := rr.r.runCommand(rr.tn, "semgrep", "", "completed", 0)
			rr.send(cmd, "a")
			rr.r.svc.EvaluateCommandCoverage(context.Background(), rr.tn.tenant, cmd)
		}
		next()
		check(t, &postgres.DB{DB: rr.r.db}, rr.tn.tenant, "gone", next)
	})
}
