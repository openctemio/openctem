package integration

// Twin snippets in pull request scans: a scan run against the merge base
// reports only what the change added, so a new copy of a snippet the
// repository already has would get the stored copy's key. When that copy is
// marked a false positive, the new, real result must still be shown to the
// job and counted by the gate (docs/architecture/deduplication.md, "Twin
// snippets in diff and partial scans").

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

func TestCISASTTwinGuard_NewCopyOfDecidedSnippetIsNotHidden(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	host := strings.TrimPrefix(r.idp.url, "https://")
	repoName := strings.ToLower(host) + "/acme/api"

	run := func(ref, sha, job string, coverage ctis.CoverageType, findings ...ctis.Finding) (map[string]any, map[string]any) {
		t.Helper()
		_, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": r.tenant.String(),
			"id_token": r.idp.token(t, cfg.Audience, "acme/api", ref, sha, map[string]any{"job_id": job})})
		id, tok := ex["run_id"].(string), ex["token"].(string)
		if id == "" {
			t.Fatalf("exchange: %v", ex)
		}
		rep := ciReport(repoName, findings...)
		rep.Metadata.CoverageType = coverage
		resp, up := r.upload(id, tok, rep)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, up)
		}
		resp, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
		}
		return up, v
	}
	blocks := func(v map[string]any, rule string) bool {
		for _, x := range v["reasons"].([]any) {
			m := x.(map[string]any)
			if m["rule_id"] == rule && m["mode"] == nil {
				return true
			}
		}
		return false
	}
	markFP := func(rule string, line int) {
		t.Helper()
		res, err := r.db.ExecContext(ctx, `UPDATE findings SET status = 'false_positive', resolution = 'false_positive'
			WHERE tenant_id = $1 AND rule_id = $2 AND start_line = $3`, r.tenant.String(), rule, line)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("marked %d findings, want 1", n)
		}
	}
	count := func(rule string) (all, fp int) {
		t.Helper()
		if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'false_positive')
			FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), rule).Scan(&all, &fp); err != nil {
			t.Fatal(err)
		}
		return all, fp
	}

	const code = "os.system(cmd)"
	one := sastWithCode("Command injection", "py.cmdi", "app/run.py", 10, code)
	twinA := sastWithCode("Eval", "py.eval", "app/eval.py", 5, "eval(x)")
	twinB := sastWithCode("Eval", "py.eval", "app/eval.py", 15, "eval(x)")

	// The default branch has one copy of the first snippet and two copies of
	// the second; its first run records them as the baseline.
	if _, v := run("main", strings.Repeat("1", 40), "1", ctis.CoverageFull, one, twinA, twinB); v["verdict"] != "pass" {
		t.Fatalf("baseline verdict: %v", v)
	}
	markFP("py.cmdi", 10)
	markFP("py.eval", 5)

	// 1. A pull request adds a second copy of the decided snippet. Its scan
	// against the merge base (incremental) reports only the new copy, with
	// occurrence 0: the stored copy's key without the guard.
	added := sastWithCode("Command injection", "py.cmdi", "app/run.py", 40, code)
	up, v := run("feature/copy", strings.Repeat("2", 40), "2", ctis.CoverageIncremental, added)
	if k := knownIndexes(t, up); len(k) != 0 {
		t.Fatalf("the new copy is reported as decided: %v", k)
	}
	if !blocks(v, "py.cmdi") {
		t.Fatalf("the new copy is not counted by the gate: %v", v["reasons"])
	}
	if all, fp := count("py.cmdi"); all != 2 || fp != 1 {
		t.Fatalf("py.cmdi findings = %d (false positive %d), want the decided copy and a new one", all, fp)
	}

	// 2. A partial scan (not marked incremental) that reports fewer copies
	// than are stored cannot tell which copy it saw: the result is not
	// matched to the decided copy.
	third := sastWithCode("Eval", "py.eval", "app/eval.py", 30, "eval(x)")
	up, v = run("feature/eval", strings.Repeat("3", 40), "3", ctis.CoveragePartial, third)
	if k := knownIndexes(t, up); len(k) != 0 {
		t.Fatalf("a copy seen by a partial scan is reported as decided: %v", k)
	}
	if !blocks(v, "py.eval") {
		t.Fatalf("the partial scan's copy is not counted by the gate: %v", v["reasons"])
	}
	if _, fp := count("py.eval"); fp != 1 {
		t.Fatalf("the decided copy changed: %d false positives", fp)
	}

	// 3. The decision still holds where the guard has nothing to guard: a
	// pull request scan that reports every copy, as the default branch has
	// them, sees the decided one as decided.
	up, _ = run("feature/full", strings.Repeat("4", 40), "4", ctis.CoveragePartial, twinA, twinB)
	if k := knownIndexes(t, up); len(k) != 1 || k[0] != cirun.DecisionFalsePositive {
		t.Fatalf("known = %v, want index 0 false_positive", k)
	}

	// 4. A decision made on a pull request holds on its next push: the copy
	// exists only on that branch, so an incremental scan reporting it again
	// is the same finding.
	prOnly := sastWithCode("SQL injection", "py.sqli", "app/db.py", 7, "cur.execute(q % x)")
	run("feature/pr", strings.Repeat("5", 40), "5", ctis.CoverageIncremental, prOnly)
	markFP("py.sqli", 7)
	up, _ = run("feature/pr", strings.Repeat("6", 40), "6", ctis.CoverageIncremental, prOnly)
	if k := knownIndexes(t, up); len(k) != 1 || k[0] != cirun.DecisionFalsePositive {
		t.Fatalf("a decision made on the pull request did not hold: %v", k)
	}

	// 5. A job of a pull request cannot turn the guard off by claiming a
	// full scan.
	again := sastWithCode("Eval", "py.eval", "app/eval.py", 60, "eval(x)")
	forged := func() (map[string]any, map[string]any) {
		_, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": r.tenant.String(),
			"id_token": r.idp.token(t, cfg.Audience, "acme/api", "feature/forged", strings.Repeat("7", 40), map[string]any{"job_id": "7"})})
		id, tok := ex["run_id"].(string), ex["token"].(string)
		rep := ciReport(repoName, again)
		rep.Metadata.CoverageType = ctis.CoverageFull
		rep.Metadata.Branch = &ctis.BranchInfo{Name: "feature/forged", CommitSHA: strings.Repeat("7", 40), BaseBranch: "main"}
		_, up := r.upload(id, tok, rep)
		_, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{})
		return up, v
	}
	// The default branch has two copies of the eval snippet and the report
	// carries one: trusted as full, it would take the decided copy's key.
	up, _ = forged()
	if k := knownIndexes(t, up); len(k) != 0 {
		t.Fatalf("a forged full-coverage claim matched the decided copy: %v", k)
	}
}
