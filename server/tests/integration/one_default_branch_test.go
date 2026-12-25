package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A repository has one default branch, and one nobody named is none
// (docs/architecture/branch-only-findings.md, "Which branch is the
// default"). A request for a full code scan used to store "main" as the
// default of a repository whose default branch is another one.

type defaultRig struct {
	*ciRuleRig
	repo shared.ID
}

const defaultRepoName = "github.com/acme/api"

// newDefaultRig is a repository with one scanned branch and, when named, a
// default branch the code host reported.
func newDefaultRig(t *testing.T, scanned, def string, f ...ctis.Finding) *defaultRig {
	t.Helper()
	r := &defaultRig{ciRuleRig: newCIRuleRig(t)}
	r.push(t, scanned, f...)
	if err := r.db.QueryRowContext(t.Context(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = $2`, r.tenant.String(), defaultRepoName).Scan(&r.repo); err != nil {
		t.Fatal(err)
	}
	r.exec(t, `UPDATE repository_branches SET is_default = false, default_source = NULL WHERE repository_id = $1`, r.repo.String())
	if def != "" {
		r.exec(t, `UPDATE repository_branches SET is_default = true, default_source = 'provider' WHERE repository_id = $1 AND name = $2`, r.repo.String(), def)
	}
	return r
}

func (r *defaultRig) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := r.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatalf("%v\n%s", err, q)
	}
}

// assumeMain stores what a request for a full code scan stored, and rewrites
// the real default's row after it, as every report does.
func (r *defaultRig) assumeMain(t *testing.T) {
	t.Helper()
	r.exec(t, `INSERT INTO repository_branches (repository_id, name, branch_type, is_default) VALUES ($1, 'main', 'main', true)`, r.repo.String())
	r.exec(t, `UPDATE repository_branches SET is_default = false WHERE repository_id = $1 AND default_source = 'provider'`, r.repo.String())
	r.exec(t, `UPDATE repository_branches SET is_default = true WHERE repository_id = $1 AND default_source = 'provider'`, r.repo.String())
}

// push runs a full scan of a branch and returns the run id, the upload's
// status and the verdict.
func (r *defaultRig) push(t *testing.T, name string, f ...ctis.Finding) (string, map[string]any, map[string]any) {
	t.Helper()
	id, tok := r.start(t, name)
	rep := ciReport(defaultRepoName, f...)
	rep.Metadata.CoverageType, rep.Tool = ctis.CoverageFull, toolWith("1.0.0", rulesA)
	rep.Dependencies = []ctis.Dependency{{ID: "p", PURL: "pkg:npm/one-default@1.0.0", Name: "one-default", AssetRef: rep.Assets[0].ID,
		Locations: []ctis.DependencyLocation{{Path: "package-lock.json"}}}}
	resp, up := r.upload(id, tok, rep)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, up)
	}
	resp, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
	return id, up, v
}

func (r *defaultRig) start(t *testing.T, name string) (string, string) {
	t.Helper()
	r.run++
	ref := "refs/heads/" + name
	if strings.HasPrefix(name, "refs/") {
		ref = name
	}
	code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{
		"iss": cirun.GitHubIssuer, "aud": r.cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
		"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77",
		"actor": "dev", "run_attempt": "1", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
	}, map[string]any{"jti": shared.NewID().String(), "ref": ref, "event_name": "push",
		"sha": fmt.Sprintf("%040d", r.run), "run_id": fmt.Sprint(900 + r.run)}), nil)
	if code != http.StatusCreated {
		t.Fatalf("exchange: %d %v", code, ex)
	}
	return ex["run_id"].(string), ex["token"].(string)
}

func (r *defaultRig) status(t *testing.T, rule string) string {
	t.Helper()
	s, _, _ := ruleChangeState(t, r.db, r.tenant, rule)
	return s
}

func (r *defaultRig) defaults(t *testing.T) (names string) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT COALESCE(string_agg(name, ',' ORDER BY name), '') FROM repository_branches WHERE repository_id = $1 AND is_default`,
		r.repo.String()).Scan(&names); err != nil {
		t.Fatal(err)
	}
	return names
}

func (r *defaultRig) history(t *testing.T) (n int) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM asset_change_events WHERE tenant_id = $1 AND asset_id = $2 AND attribute = 'default_branch'`,
		r.tenant.String(), r.repo.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func odFinding(rule string, line int) ctis.Finding {
	return ciFinding("Finding "+rule, rule, "high", ctis.FindingTypeVulnerability, rule+".go", line)
}

func newCount(v map[string]any) float64 {
	s, _ := v["summary"].(map[string]any)
	n, _ := s["new"].(float64)
	return n
}

func TestOneDefault_GateComparesWithTheRealDefault(t *testing.T) {
	known := odFinding("go.known", 3)
	r := newDefaultRig(t, "develop", "develop", known)
	r.assumeMain(t)

	id, up, _ := r.push(t, "develop", known)
	run, err := r.svc.GetRun(context.Background(), r.tenant, shared.MustIDFromString(id))
	if err != nil {
		t.Fatal(err)
	}
	if run.DefaultBranch != "develop" || !run.IsDefaultBranch {
		t.Errorf("a run of develop is judged against %q (default run: %v)", run.DefaultBranch, run.IsDefaultBranch)
	}
	if _, kept := up["packages_kept_on_run"]; kept {
		t.Errorf("the default branch's packages were left out of the repository's list: %v", up)
	}
	_, _, v := r.push(t, "feature/x", known)
	if n := newCount(v); n != 0 {
		t.Errorf("a finding open on develop counts as new on a feature branch: %v", v)
	}
	// The repair: the mark is gone, once, in the audit log and the history.
	if d := r.defaults(t); d != "develop" {
		t.Errorf("default branches after a run: %q", d)
	}
	if n, h := r.auditCount(r.tenant, "branch.set_default", "assumed"), r.history(t); n != 1 || h != 1 {
		t.Errorf("repair written %d times to the audit log, %d times to the history", n, h)
	}
}

func TestOneDefault_ReturnedFindingReopens(t *testing.T) {
	// What an earlier report left behind whose reopening was withheld: seen
	// again on develop, still closed.
	const withheld = `WITH o AS (UPDATE finding_branch_occurrences o SET status = 'open', resolved_at = NULL, resolved_reason = NULL, last_seen_at = NOW()
			FROM findings f WHERE f.id = o.finding_id AND f.tenant_id = $1 AND f.rule_id = 'go.back')
		UPDATE findings SET last_seen_at = NOW(), resolution = 'fixed' WHERE tenant_id = $1 AND rule_id = 'go.back'`
	for name, then := range map[string]string{
		"closed by a scan":                  "",
		"closed by a person":                `UPDATE findings SET resolution = 'fixed' WHERE tenant_id = $1 AND rule_id = 'go.back'`,
		"closed by a person, withheld once": withheld,
	} {
		t.Run(name, func(t *testing.T) {
			back := odFinding("go.back", 5)
			r := newDefaultRig(t, "develop", "develop", back)
			r.push(t, "develop")
			if s := r.status(t, "go.back"); s != "resolved" {
				t.Fatalf("setup: %s", s)
			}
			r.assumeMain(t)
			if then != "" {
				r.exec(t, then, r.tenant.String())
			}
			r.push(t, "develop", back)
			if s := r.status(t, "go.back"); s == "resolved" {
				t.Fatal("a finding seen again on the default branch stayed closed")
			}
		})
	}
}

// A scan of main closes nothing that is open on develop: neither while main
// is only assumed to be the default, nor when it was scanned and carries the
// mark too.
func TestOneDefault_SecondDefaultClosesNothing(t *testing.T) {
	keep := odFinding("go.keep", 7)
	r := newDefaultRig(t, "develop", "develop", keep)
	r.assumeMain(t)
	r.push(t, "main")
	r.push(t, "main")
	if s := r.status(t, "go.keep"); s != "new" {
		t.Fatalf("a scan of main closed a finding open on develop: %s", s)
	}
	r.push(t, "main", keep)
	r.exec(t, `UPDATE repository_branches SET is_default = true WHERE repository_id = $1 AND name = 'main'`, r.repo.String())
	_, _, v := r.push(t, "main")
	if s := r.status(t, "go.keep"); s != "new" {
		t.Fatalf("main, also marked default, closed a finding open on develop: %s", s)
	}
	if !hasReason(v, cirun.ReasonClosingOff) {
		t.Errorf("the verdict does not say that nothing closes: %v", v)
	}
	// A finding closed as fixed that comes back opens on either of them.
	r.exec(t, `UPDATE findings SET status = 'resolved', resolution = 'fixed', closure_reason = 'fixed', resolved_at = NOW()
		WHERE tenant_id = $1 AND rule_id = 'go.keep'`, r.tenant.String())
	r.push(t, "develop", keep)
	if s := r.status(t, "go.keep"); s == "resolved" {
		t.Error("a finding a person closed stayed closed when develop reported it again")
	}
	// Once a person names the default branch, scans of it close again.
	repo := postgres.NewBranchRepository(r.db)
	dev, err := repo.GetByName(context.Background(), r.repo, "develop")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetDefaultBranch(context.Background(), r.repo, dev.ID(), branch.DefaultSourceAdmin); err != nil {
		t.Fatal(err)
	}
	if _, _, v = r.push(t, "develop"); hasReason(v, cirun.ReasonClosingOff) {
		t.Errorf("one default branch, and still nothing closes: %v", v)
	}
	if s := r.status(t, "go.keep"); s != "resolved" {
		t.Errorf("fixed on the default branch and still open: %s", s)
	}
}

// The branch a finding was found on is gone at the code host and another one
// is the default now. Reported there, the finding follows it and closes with
// it. Never reported there, no scan of the new default proves it fixed: it
// stays open.
func TestOneDefault_FindingOfAGoneBranch(t *testing.T) {
	moved, left := odFinding("go.moved", 11), odFinding("go.left", 12)
	r := newDefaultRig(t, "old", "old", moved, left)
	r.push(t, "develop", moved)
	repo := postgres.NewBranchRepository(r.db)
	dev, err := repo.GetByName(context.Background(), r.repo, "develop")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.ReplaceDefaultBranch(context.Background(), r.repo, dev.ID(), branch.DefaultSourceConnection); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	r.push(t, "develop", moved)
	r.push(t, "develop")
	if a, b := r.status(t, "go.moved"), r.status(t, "go.left"); a != "resolved" || b != "new" {
		t.Fatalf("reported on the new default branch and then gone: %s; never reported there: %s", a, b)
	}
}

// The default branch is not known, because the only one marked is a main
// nobody named or because none is marked at all: nothing closes, a finding
// seen again is open, packages are only added, findings count, and the verdict
// says what is missing.
func TestOneDefault_NotKnown(t *testing.T) {
	for _, assumed := range []bool{true, false} {
		t.Run(fmt.Sprintf("a main nobody named is marked=%v", assumed), func(t *testing.T) {
			f := odFinding("go.uat", 9)
			r := newDefaultRig(t, "uat", "", f)
			if assumed {
				r.exec(t, `INSERT INTO repository_branches (repository_id, name, branch_type, is_default) VALUES ($1, 'main', 'main', true)`, r.repo.String())
			}

			r.push(t, "uat")
			if s := r.status(t, "go.uat"); s != "new" {
				t.Errorf("closed without a known default branch: %s", s)
			}
			// What was hidden as a feature branch's finding counts again.
			r.exec(t, `UPDATE findings SET branch_only = true WHERE tenant_id = $1 AND rule_id = 'go.uat'`, r.tenant.String())
			r.push(t, "uat", f)
			var hidden bool
			if err := r.db.QueryRowContext(t.Context(), `SELECT branch_only FROM findings WHERE tenant_id = $1 AND rule_id = 'go.uat'`, r.tenant.String()).Scan(&hidden); err != nil || hidden {
				t.Errorf("the only branch's finding does not count (%v)", err)
			}
			r.exec(t, `UPDATE findings SET status = 'resolved', resolution = 'auto_fixed', closure_reason = 'fixed', verification = 'covered_scan', resolved_at = NOW(), branch_only = false
				WHERE tenant_id = $1 AND rule_id = 'go.uat'`, r.tenant.String())
			_, up, v := r.push(t, "uat", f)
			if s := r.status(t, "go.uat"); s == "resolved" {
				t.Error("a finding seen again stayed closed while the default branch is not known")
			}
			if !hasReason(v, cirun.ReasonNoBaseline) {
				t.Errorf("every finding counts as new without a word: %v", v)
			}
			if !hasReason(v, cirun.ReasonClosingOff) {
				t.Errorf("the verdict does not say that nothing closes: %v", v)
			}
			if _, kept := up["packages_kept_on_run"]; kept {
				t.Errorf("packages left out: %v", up)
			}

			// The branch API and code scanning name none, also after a full
			// code scan was requested.
			ctx := context.Background()
			scans := postgres.NewCodeScanRepository(r.db)
			if err := scans.EnsureDefaultBranch(ctx, r.tenant, r.repo, "main"); err != nil {
				t.Fatal(err)
			}
			if d := r.defaults(t); d != "" {
				t.Errorf("default branch %q, want none", d)
			}
			if b, err := postgres.NewBranchRepository(r.db).GetDefaultBranch(ctx, r.repo); err == nil {
				t.Errorf("default branch %q, want not known", b.Name())
			}
			list, err := scans.Branches(ctx, r.tenant, []shared.ID{r.repo})
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range list[r.repo] {
				if b.IsDefault {
					t.Errorf("code scanning takes %q as the default", b.Name)
				}
			}
		})
	}
}

func TestOneDefault_RunsCrossOnRepair(t *testing.T) {
	r := newDefaultRig(t, "develop", "develop", odFinding("go.x", 1))
	r.assumeMain(t)
	repo := postgres.NewBranchRepository(r.db)
	var wg sync.WaitGroup
	cleared := make(chan bool, 16)
	for i := range 16 {
		wg.Go(func() {
			ok, err := repo.ClearAssumedDefault(context.Background(), r.repo)
			if err != nil {
				t.Error(err)
			}
			cleared <- ok
			if i%2 == 0 {
				if b, err := repo.GetDefaultBranch(context.Background(), r.repo); err != nil || b.Name() != "develop" {
					t.Errorf("default read while it is repaired: %v %v", b, err)
				}
			}
		})
	}
	wg.Wait()
	close(cleared)
	n := 0
	for ok := range cleared {
		if ok {
			n++
		}
	}
	if d, h := r.defaults(t), r.history(t); n != 1 || h != 1 || d != "develop" {
		t.Fatalf("%d repairs, %d history entries, default %q", n, h, d)
	}
}

// A person's choice is never changed by a run, also when nothing was ever
// reported on the branch they chose.
func TestOneDefault_APersonsChoiceStays(t *testing.T) {
	r := newDefaultRig(t, "develop", "", odFinding("go.p", 1))
	r.exec(t, `INSERT INTO repository_branches (repository_id, name, branch_type, is_default, default_source) VALUES ($1, 'main', 'main', true, 'admin')`, r.repo.String())
	id, _, _ := r.push(t, "develop")
	run, err := r.svc.GetRun(context.Background(), r.tenant, shared.MustIDFromString(id))
	if err != nil || run.DefaultBranch != "main" || run.IsDefaultBranch || r.defaults(t) != "main" {
		t.Fatalf("run against %q, defaults %q (%v)", run.DefaultBranch, r.defaults(t), err)
	}
	b, err := postgres.NewBranchRepository(r.db).GetDefaultBranch(context.Background(), r.repo)
	if err != nil || b.DefaultSource() != branch.DefaultSourceAdmin {
		t.Fatalf("%v %v", b, err)
	}
}

// A repository import names the default branch and its last commit. That is
// no scan: the verdict says that there was nothing to compare with and which
// branch was scanned, until the default branch is scanned, also when that
// scan finds nothing.
func TestOneDefault_AnImportedBranchWasNeverScanned(t *testing.T) {
	f := odFinding("go.i", 1)
	r := newDefaultRig(t, "develop", "", f)
	r.exec(t, `INSERT INTO repository_branches (repository_id, name, branch_type, is_default, default_source, last_commit_sha, last_commit_at)
		VALUES ($1, 'main', 'main', true, 'provider', 'abc1234', NOW())`, r.repo.String())
	_, _, v := r.push(t, "develop", f)
	if text := fmt.Sprint(v["reasons"]); !hasReason(v, cirun.ReasonNoBaseline) || !strings.Contains(text, `"main" was never scanned; develop was scanned on`) {
		t.Errorf("the verdict does not say that main was never scanned: %s", text)
	}
	r.push(t, "main")
	if _, _, v = r.push(t, "develop", f); hasReason(v, cirun.ReasonNoBaseline) || newCount(v) != 1 {
		t.Errorf("main was scanned and had no finding: %v", v)
	}
}

// A tag's run closes nothing whatever the default branch is, so its verdict
// does not speak of it, and a tag is never named as the branch scanned last.
func TestOneDefault_ATagsRun(t *testing.T) {
	f := odFinding("go.t", 1)
	r := newDefaultRig(t, "develop", "", f)
	if _, _, v := r.push(t, "develop", f); !hasReason(v, cirun.ReasonClosingOff) {
		t.Fatalf("setup: %v", v)
	}
	if _, _, v := r.push(t, "refs/tags/v1.2.0", f); hasReason(v, cirun.ReasonClosingOff) {
		t.Errorf("a tag's verdict says that its run closes no finding: %v", v)
	}
	name, _, err := postgres.NewBranchRepository(r.db).LastScannedBranch(context.Background(), r.tenant, r.repo, "main")
	if err != nil || name != "develop" {
		t.Errorf("scanned last: %q (%v), want develop", name, err)
	}
}
