package integration

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The repository's package list, which opens and closes findings through
// version matching, is written only by CI runs of the default branch
// (docs/architecture/software-components.md). Through the real exchange,
// upload, evaluate and matcher.
func TestCIInventoryFollowsDefaultBranch(t *testing.T) {
	const affected, fixed = "1.4.2", "2.1.0"
	push := func(ref string) map[string]any { return map[string]any{"ref": ref, "event_name": "push"} }
	scenarios := []struct {
		name    string
		claims  map[string]any
		protect string
		// noDefault: nobody knows the default branch. guessOnly: only the
		// connection's default_branch, which nobody confirmed.
		noDefault, guessOnly bool
		writes               bool
		// adds: packages are added, none is removed.
		adds bool
		// refused: the upload is not applied at all (a tag run names no
		// branch, which the report format needs); it must still change
		// nothing.
		refused bool
	}{
		{name: "pull request", claims: map[string]any{"ref": "refs/pull/5/merge", "head_ref": "x", "base_ref": "main", "event_name": "pull_request"}},
		{name: "pull request from a branch called main", claims: map[string]any{"ref": "refs/pull/6/merge", "head_ref": "main", "base_ref": "main", "event_name": "pull_request"}},
		{name: "fork event", claims: map[string]any{"ref": "refs/heads/main", "event_name": "pull_request_target"}},
		{name: "tag", claims: map[string]any{"ref": "refs/tags/v2.1.0", "ref_type": "tag", "event_name": "push"}, refused: true},
		{name: "feature branch", claims: push("refs/heads/feature/x")},
		{name: "protected release branch", claims: push("refs/heads/release/1.x"), protect: "release/1.x"},
		{name: "nothing known, push to master", claims: push("refs/heads/master"), noDefault: true, adds: true},
		{name: "only the connection's guess, push to master", claims: push("refs/heads/master"), guessOnly: true, adds: true},
		{name: "only the connection's guess, scheduled run on master", claims: map[string]any{"ref": "refs/heads/master", "event_name": "schedule"}, guessOnly: true, adds: true},
		{name: "only the connection's guess, pull request", claims: map[string]any{"ref": "refs/pull/7/merge", "head_ref": "master", "base_ref": "master", "event_name": "pull_request"}, guessOnly: true},
		{name: "only the connection's guess, fork event", claims: map[string]any{"ref": "refs/heads/master", "event_name": "pull_request_target"}, guessOnly: true},
		{name: "only the connection's guess, tag", claims: map[string]any{"ref": "refs/tags/v2", "ref_type": "tag", "event_name": "push"}, guessOnly: true, refused: true},
		{name: "push to main", claims: push("refs/heads/main"), writes: true},
		{name: "scheduled run on main", claims: map[string]any{"ref": "refs/heads/main", "event_name": "schedule"}, writes: true},
	}
	for _, mode := range []string{"automatic", "review"} {
		for _, sc := range scenarios {
			t.Run(mode+"/"+sc.name, func(t *testing.T) {
				e := newPkgMatchEnv(t)
				if mode == "review" {
					e.svc.SetClosureSettings(reviewClosing{})
				}
				tn, other := e.tenant("ci-inv", true), e.tenant("ci-inv-other", true)
				r := newProviderRig(t)
				runN := 0
				// scan uploads one package version from a run of tenant.
				scan := func(tenant shared.ID, cfg *cirun.TrustConfig, version string, claims map[string]any) map[string]any {
					t.Helper()
					runN++
					base := map[string]any{
						"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
						"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77",
						"actor": "dev", "run_attempt": "1", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
						"sha": fmt.Sprintf("%040d", runN), "run_id": fmt.Sprint(runN), "jti": shared.NewID().String(),
					}
					code, ex := r.exchangeWith(tenant, r.idp.sign(t, base, claims), nil)
					require.Equal(t, http.StatusCreated, code, "%v", ex)
					rep := ciReport("github.com/acme/api")
					// What the upload says about its own branch decides nothing.
					rep.Metadata.Branch = &ctis.BranchInfo{Name: "main", IsDefaultBranch: true}
					rep.Dependencies = []ctis.Dependency{{ID: "p", PURL: e.purl(version), Name: e.pkgName, AssetRef: rep.Assets[0].ID,
						Locations: []ctis.DependencyLocation{{Path: "package-lock.json"}}}}
					resp, out := r.upload(ex["run_id"].(string), ex["token"].(string), rep)
					require.Equal(t, http.StatusAccepted, resp.StatusCode, "%v", out)
					resp, v := r.post("/api/v1/ci/runs/"+ex["run_id"].(string)+"/evaluate", ex["token"].(string), nil)
					require.Equal(t, http.StatusOK, resp.StatusCode, "%v", v)
					e.svc.SoftwareChanged(tenant, []shared.ID{shared.MustIDFromString(ex["repository_asset_id"].(string))})
					e.run()
					return out
				}
				versions := func(tenant shared.ID) (out []string) {
					t.Helper()
					rows, err := e.pdb.QueryContext(t.Context(), `SELECT v.raw FROM asset_software s JOIN software_versions v ON v.id = s.software_version_id
						WHERE s.tenant_id = $1 AND s.product_id = $2 AND s.superseded_at IS NULL ORDER BY 1`, tenant.String(), e.productID)
					require.NoError(t, err)
					defer rows.Close()
					for rows.Next() {
						var v string
						require.NoError(t, rows.Scan(&v))
						out = append(out, v)
					}
					require.NoError(t, rows.Err())
					return out
				}
				trust := func(tenant shared.ID) *cirun.TrustConfig {
					return r.trustFor(tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}, AllowForkPullRequests: true})
				}
				cfg, otherCfg := trust(tn), trust(other)
				main := push("refs/heads/main")

				scan(other, otherCfg, affected, main)
				require.Len(t, e.findings(other), 1)
				scan(tn, cfg, affected, main)
				require.Equal(t, []string{affected}, versions(tn))
				require.Len(t, e.findings(tn), 1)
				if sc.protect != "" {
					// The code host protects the branch.
					_, err := e.pdb.ExecContext(t.Context(), `INSERT INTO repository_branches (repository_id, name, branch_type, is_protected)
						SELECT id, $2, 'release', TRUE FROM assets WHERE tenant_id = $1 AND name = 'github.com/acme/api'`, tn.String(), sc.protect)
					require.NoError(t, err)
				}
				if sc.noDefault {
					_, err := e.pdb.ExecContext(t.Context(), `UPDATE ci_trust_configs SET default_branch = '' WHERE tenant_id = $1`, tn.String())
					require.NoError(t, err)
				}
				if sc.noDefault || sc.guessOnly {
					_, err := e.pdb.ExecContext(t.Context(), `UPDATE repository_branches b SET is_default = FALSE FROM assets a WHERE a.id = b.repository_id AND a.tenant_id = $1`, tn.String())
					require.NoError(t, err)
				} else {
					// The code host named the default branch.
					_, err := e.pdb.ExecContext(t.Context(), `INSERT INTO repository_branches (repository_id, name, branch_type, is_default, default_source)
						SELECT id, 'main', 'main', TRUE, 'provider' FROM assets WHERE tenant_id = $1 AND name = 'github.com/acme/api'
						ON CONFLICT (repository_id, name) DO UPDATE SET is_default = TRUE, default_source = 'provider'`, tn.String())
					require.NoError(t, err)
				}

				// The other version arrives: nothing closes unless the run is main's.
				out := scan(tn, cfg, fixed, sc.claims)
				got := e.findings(tn)
				require.Len(t, got, 1)
				pending, _, _ := e.proposals(tn)
				if sc.writes {
					require.Equal(t, []string{fixed}, versions(tn))
					require.NotContains(t, out, "packages_kept_on_run")
					if mode == "automatic" {
						require.Equal(t, "resolved", got[0].Status)
					} else {
						require.Equal(t, "new", got[0].Status)
						require.Equal(t, 1, pending)
					}
				} else if sc.adds {
					require.Equal(t, "new", got[0].Status, "the finding closed; package list %v", versions(tn))
					require.Zero(t, pending)
					require.Equal(t, []string{affected, fixed}, versions(tn))
					require.NotContains(t, out, "packages_kept_on_run")
					require.NotEmpty(t, out["packages_note"])
				} else {
					require.Equal(t, "new", got[0].Status, "the finding closed; package list %v", versions(tn))
					require.Zero(t, pending)
					require.Equal(t, []string{affected}, versions(tn))
					if sc.refused {
						require.Equal(t, "failed", out["status"])
					} else {
						require.EqualValues(t, 1, out["packages_kept_on_run"], "%v", out)
						require.Equal(t, []any{e.purl(fixed)}, out["kept_packages"])
						require.NotEmpty(t, out["packages_note"])
					}
				}
				// The other organization's repository of the same name is untouched.
				require.Equal(t, []string{affected}, versions(other))
				require.Equal(t, "new", e.findings(other)[0].Status)
			})
		}
	}

	// A token that names no branch gets no run, so it has nothing to upload to.
	t.Run("a token without a branch gets no run", func(t *testing.T) {
		r := newProviderRig(t)
		cfg := r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})
		code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{
			"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main", "repository": "acme/api",
			"repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77", "actor": "dev", "run_attempt": "1",
			"workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main", "event_name": "push",
			"sha": fmt.Sprintf("%040d", 8), "run_id": "8", "jti": shared.NewID().String()}, nil), nil)
		require.Equal(t, http.StatusUnauthorized, code, "%v", ex)
		var runs int
		require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM ci_runs WHERE tenant_id = $1`, r.tenant.String()).Scan(&runs))
		require.Zero(t, runs)
	})

	// A vulnerable package only a pull request adds opens nothing.
	t.Run("a pull request opens nothing", func(t *testing.T) {
		e := newPkgMatchEnv(t)
		tn := e.tenant("ci-inv-open", true)
		r := newProviderRig(t)
		cfg := r.trustFor(tn, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})
		code, ex := r.exchangeWith(tn, r.idp.sign(t, map[string]any{
			"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:acme/api:pull_request", "repository": "acme/api",
			"repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77", "actor": "dev", "run_attempt": "1",
			"workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main", "ref": "refs/pull/9/merge", "base_ref": "main",
			"event_name": "pull_request", "sha": fmt.Sprintf("%040d", 9), "run_id": "9", "jti": shared.NewID().String()}, nil), nil)
		require.Equal(t, http.StatusCreated, code, "%v", ex)
		rep := ciReport("github.com/acme/api")
		rep.Dependencies = []ctis.Dependency{{ID: "p", PURL: e.purl(affected), Name: e.pkgName, AssetRef: rep.Assets[0].ID,
			Locations: []ctis.DependencyLocation{{Path: "package-lock.json"}}}}
		resp, out := r.upload(ex["run_id"].(string), ex["token"].(string), rep)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, "%v", out)
		asset := shared.MustIDFromString(ex["repository_asset_id"].(string))
		e.svc.SoftwareChanged(tn, []shared.ID{asset})
		e.run()
		require.Empty(t, e.findings(tn))
		var links int
		require.NoError(t, (&postgres.DB{DB: r.db.DB}).QueryRowContext(t.Context(), `SELECT count(*) FROM asset_software WHERE tenant_id = $1`, tn.String()).Scan(&links))
		require.Zero(t, links)
	})
}
