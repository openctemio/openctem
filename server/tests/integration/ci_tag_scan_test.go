package integration

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A scan of a tag (docs/specs/ci-tag-scans.md): stored and judged on a scope
// of its own, "tag:<name>"; it never counts, closes nothing and writes no
// package list.
func TestCITagScan(t *testing.T) {
	r := newProviderRig(t)
	r.svc.SetSecretExposure(cirunapp.NewSecretExposure(r.repo, postgres.NewRemediationTaskRepository(r.db), logger.NewNop()))
	runN := 0
	trust := func(tenant shared.ID, rules cirun.Rules) *cirun.TrustConfig {
		rules.Owners = []string{"acme"}
		return r.trustFor(tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, rules)
	}
	exchange := func(tenant shared.ID, cfg *cirun.TrustConfig, claims map[string]any) (int, map[string]any) {
		t.Helper()
		runN++
		return r.exchangeWith(tenant, r.idp.sign(t, map[string]any{
			"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main", "repository": "acme/api",
			"repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77", "actor": "dev", "run_attempt": "1",
			"workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main", "sha": fmt.Sprintf("%040d", runN),
			"run_id": fmt.Sprint(runN), "jti": shared.NewID().String()}, claims), nil)
	}
	type result struct {
		upload, verdict map[string]any
		runID           string
	}
	scan := func(tenant shared.ID, cfg *cirun.TrustConfig, claims map[string]any, coverage ctis.CoverageType, f ...ctis.Finding) result {
		t.Helper()
		code, ex := exchange(tenant, cfg, claims)
		require.Equal(t, http.StatusCreated, code, "%v", ex)
		run, tok := ex["run_id"].(string), ex["token"].(string)
		rep := ciReport("github.com/acme/api", f...)
		rep.Metadata.CoverageType = coverage
		rep.Dependencies = []ctis.Dependency{{ID: "p", PURL: "pkg:npm/left-pad@1.3.0", Name: "left-pad", AssetRef: rep.Assets[0].ID,
			Locations: []ctis.DependencyLocation{{Path: "package-lock.json"}}}}
		resp, up := r.upload(run, tok, rep)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, "%v", up)
		resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", v)
		return result{upload: up, verdict: v, runID: run}
	}
	tag := func(name string) map[string]any {
		return map[string]any{"ref": "refs/tags/" + name, "ref_type": "tag", "event_name": "push"}
	}
	mainPush := map[string]any{"ref": "refs/heads/main", "event_name": "push"}
	// finding reads one finding of the tenant and the branches it is on.
	type row struct {
		status     string
		branchOnly bool
		places     []string
	}
	finding := func(tenant shared.ID, rule string) row {
		t.Helper()
		var out row
		var id string
		require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT id, status, branch_only FROM findings WHERE tenant_id = $1 AND rule_id = $2`,
			tenant.String(), rule).Scan(&id, &out.status, &out.branchOnly))
		rows, err := r.db.QueryContext(t.Context(), `SELECT b.name || ':' || o.status FROM finding_branch_occurrences o
			JOIN repository_branches b ON b.id = o.branch_id WHERE o.tenant_id = $1 AND o.finding_id = $2 ORDER BY 1`, tenant.String(), id)
		require.NoError(t, err)
		defer rows.Close()
		for rows.Next() {
			var p string
			require.NoError(t, rows.Scan(&p))
			out.places = append(out.places, p)
		}
		require.NoError(t, rows.Err())
		return out
	}
	old := ciFinding("Old problem", "rule.old", "high", ctis.FindingTypeVulnerability, "old.go", 3)
	added := ciFinding("Tag problem", "rule.tag", "high", ctis.FindingTypeVulnerability, "tag.go", 7)
	secret := ciFinding("Tag secret", "rule.secret", "critical", ctis.FindingTypeSecret, "release.env", 1)

	cfg, otherCfg := trust(r.tenant, cirun.Rules{AllowForkPullRequests: true}), trust(r.other, cirun.Rules{})
	scan(r.other, otherCfg, mainPush, ctis.CoverageFull, old)
	scan(r.tenant, cfg, mainPush, ctis.CoverageFull, old)

	// Stored on the tag, judged against main, left out of what counts.
	got := scan(r.tenant, cfg, tag("v1.2.0"), ctis.CoverageFull, old, added)
	require.Equal(t, "applied", got.upload["status"], "%v", got.upload)
	require.Equal(t, row{status: "new", branchOnly: true, places: []string{"tag:v1.2.0:open"}}, finding(r.tenant, "rule.tag"))
	require.Equal(t, row{status: "new", places: []string{"main:open", "tag:v1.2.0:open"}}, finding(r.tenant, "rule.old"))
	require.EqualValues(t, map[string]any{"evaluated": 2.0, "new": 1.0, "pre_existing": 1.0, "accepted": 0.0, "blocking": 1.0}, got.verdict["summary"])
	require.Equal(t, "main", got.verdict["baseline"].(map[string]any)["branch"])
	// Its packages stay on the run.
	require.EqualValues(t, 1, got.upload["packages_kept_on_run"], "%v", got.upload)

	// A full tag scan that reports nothing closes nothing, not even on the tag.
	require.Equal(t, "applied", scan(r.tenant, cfg, tag("v1.2.0"), ctis.CoverageFull).upload["status"])
	require.Equal(t, row{status: "new", places: []string{"main:open", "tag:v1.2.0:open"}}, finding(r.tenant, "rule.old"))
	require.Equal(t, "new", finding(r.tenant, "rule.tag").status)

	// A tag and a branch of the same name keep their results apart.
	scan(r.tenant, cfg, map[string]any{"ref": "refs/heads/v1.2.0", "event_name": "push"}, ctis.CoveragePartial, added)
	require.Equal(t, []string{"tag:v1.2.0:open", "v1.2.0:open"}, finding(r.tenant, "rule.tag").places)

	// A real, protected branch called "tag/v2" is not the scope of the tag v2.
	var realBranch string
	require.NoError(t, r.db.QueryRowContext(t.Context(), `INSERT INTO repository_branches (repository_id, name, branch_type, is_protected)
		SELECT repository_id, 'tag/v2', 'other', true FROM repository_branches b JOIN assets a ON a.id = b.repository_id
		WHERE a.tenant_id = $1 AND b.name = 'main' RETURNING id`, r.tenant.String()).Scan(&realBranch))
	scan(r.tenant, cfg, tag("v2"), ctis.CoverageFull, ciFinding("Clash", "rule.clash", "high", ctis.FindingTypeVulnerability, "c.go", 2))
	require.Equal(t, row{status: "new", branchOnly: true, places: []string{"tag:v2:open"}}, finding(r.tenant, "rule.clash"))

	// A secret on a tag is raised at once, as on any branch.
	scan(r.tenant, cfg, tag("v1.2.1"), ctis.CoverageFull, secret)
	require.False(t, finding(r.tenant, "rule.secret").branchOnly)

	// A fork event on a tag is a fork event.
	fork := tag("v9")
	fork["event_name"] = "workflow_run"
	scan(r.tenant, cfg, fork, ctis.CoverageFull, ciFinding("Fork", "rule.fork", "high", ctis.FindingTypeVulnerability, "f.go", 1))
	require.Equal(t, []string{"fork/workflow_run:open"}, finding(r.tenant, "rule.fork").places)

	// A connection that lists other refs admits no tag.
	limited := newProviderRig(t)
	lcfg := limited.trustFor(limited.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}, Refs: []string{"main"}})
	code, _ := limited.exchangeWith(limited.tenant, limited.idp.sign(t, map[string]any{"iss": cirun.GitHubIssuer, "aud": lcfg.Audience,
		"sub": "repo:acme/api:ref:refs/tags/v1", "repository": "acme/api", "repository_id": "4242", "repository_owner": "acme",
		"repository_owner_id": "77", "actor": "dev", "run_attempt": "1", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
		"sha": fmt.Sprintf("%040d", 1), "run_id": "1", "jti": shared.NewID().String()}, tag("v1")), nil)
	require.Equal(t, http.StatusUnauthorized, code)

	// The other organization's repository of the same name is unchanged.
	require.Equal(t, row{status: "new", places: []string{"main:open"}}, finding(r.other, "rule.old"))
	var n int
	require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM findings WHERE tenant_id = $1`, r.other.String()).Scan(&n))
	require.Equal(t, 1, n)
}
