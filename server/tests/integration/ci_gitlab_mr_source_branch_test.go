package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// A GitLab merge request pipeline's token names its source branch as ref. A
// fork's "main" merging into the repository (or a branch "main" merging into
// a release branch) must not be a default-branch run: its findings stay
// branch-only on the merge request's own scope, never default-branch
// exposure. Before, the run was recorded as a default-branch run and its
// findings became organization findings on main.
func TestCIGitLabMergeRequestFromBranchNamedMainIsNotDefaultBranch(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	host := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://"))
	repoName := host + "/acme/api"
	const sha = "6666666666666666666666666666666666666666"

	exchange := func(source, job, event string) (map[string]any, string, string) {
		t.Helper()
		over := map[string]any{"job_id": job, "pipeline_source": event, "ref_protected": "true"}
		resp, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": r.tenant.String(),
			"id_token": r.idp.token(t, cfg.Audience, "acme/api", source, sha, over)})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("exchange: %d %v", resp.StatusCode, ex)
		}
		return ex, ex["run_id"].(string), ex["token"].(string)
	}
	// The default branch is known: a push to main is scanned clean.
	ex, run, tok := exchange("main", "1", "push")
	if d, _ := ex["is_default_branch"].(bool); !d {
		t.Fatalf("push to main is not a default-branch run: %v", ex)
	}
	if resp, out := r.upload(run, tok, ciReport(repoName, ciFinding("Info", "go.info.mr", "low", ctis.FindingTypeVulnerability, "a.go", 1))); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, out)
	}
	if resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}

	// A merge request pipeline whose source branch is also called main.
	ex, run, tok = exchange("main", "2", "merge_request_event")
	if d, _ := ex["is_default_branch"].(bool); d {
		t.Fatalf("merge request pipeline from a branch named main is a default-branch run: %v", ex)
	}
	vuln := ciFinding("SQL injection", "go.sqli.mr", "high", ctis.FindingTypeVulnerability, "db.go", 7)
	if resp, out := r.upload(run, tok, ciReport(repoName, vuln)); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, out)
	}
	if resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
	var branchOnly bool
	if err := r.db.QueryRowContext(ctx, `SELECT branch_only FROM findings WHERE tenant_id = $1 AND rule_id = 'go.sqli.mr'`,
		r.tenant.String()).Scan(&branchOnly); err != nil || !branchOnly {
		t.Fatalf("merge request finding promoted to a default-branch finding: branch_only=%v %v", branchOnly, err)
	}
	var onMain int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM finding_branch_occurrences o JOIN repository_branches b ON b.id = o.branch_id
		JOIN findings f ON f.id = o.finding_id WHERE f.tenant_id = $1 AND f.rule_id = 'go.sqli.mr' AND b.name = 'main'`,
		r.tenant.String()).Scan(&onMain); err != nil {
		t.Fatalf("occurrences: %v", err)
	}
	if onMain != 0 {
		t.Fatalf("merge request finding recorded on the real main branch (%d rows)", onMain)
	}
	var isDefault bool
	if err := r.db.QueryRowContext(ctx, `SELECT is_default_branch FROM ci_runs WHERE tenant_id = $1 AND id = $2`,
		r.tenant.String(), run).Scan(&isDefault); err != nil || isDefault {
		t.Fatalf("stored run is_default_branch=%v %v", isDefault, err)
	}
}
