package integration

import (
	"context"
	"errors"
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

// originAnswers answers the code host's side of the check, one answer per
// call, the last one repeated.
type originAnswers struct {
	answers []func() (bool, error)
	calls   int
}

func (o *originAnswers) SameRepository(context.Context, *cirun.Run) (bool, error) {
	a := o.answers[min(o.calls, len(o.answers)-1)]
	o.calls++
	return a()
}

// A secret a pull or merge request reports becomes an organization finding
// with a rotation task only when the code host says the changes come from the
// repository itself. Otherwise it stays on the request, where the merge check
// still blocks it.
func TestCIRequestSecretNeedsKnownOrigin(t *testing.T) {
	own := func() (bool, error) { return true, nil }
	foreign := func() (bool, error) { return false, nil }
	down := func() (bool, error) { return false, errors.New("code host down") }
	pullRequest := map[string]any{"ref": "refs/pull/5/merge", "base_ref": "main", "event_name": "pull_request"}
	cases := []struct {
		name    string
		claims  map[string]any
		answers []func() (bool, error)
		raised  bool
	}{
		{"own pull request", pullRequest, []func() (bool, error){own}, true},
		{"fork", pullRequest, []func() (bool, error){foreign}, false},
		{"nobody to ask", pullRequest, nil, false},
		{"code host down", pullRequest, []func() (bool, error){down}, false},
		{"code host back before the verdict", pullRequest, []func() (bool, error){down, own}, true},
		{"push of a branch", map[string]any{"ref": "refs/heads/feature/x", "event_name": "push"}, []func() (bool, error){foreign}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newProviderRig(t)
			r.svc.SetSecretExposure(cirunapp.NewSecretExposure(r.repo, postgres.NewRemediationTaskRepository(r.db), logger.NewNop()))
			origin := &originAnswers{answers: c.answers}
			if c.answers != nil {
				r.svc.SetOriginChecker(origin)
			}
			cfg := r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})
			run := func(n int, claims map[string]any, f ...ctis.Finding) map[string]any {
				t.Helper()
				code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{"iss": cirun.GitHubIssuer, "aud": cfg.Audience,
					"sub": "repo:acme/api:ref:refs/heads/main", "repository": "acme/api", "repository_id": "4242", "repository_owner": "acme",
					"repository_owner_id": "77", "actor": "dev", "run_attempt": "1", "repository_visibility": "private",
					"workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main", "sha": fmt.Sprintf("%040d", n),
					"run_id": fmt.Sprint(n), "jti": shared.NewID().String()}, claims), nil)
				require.Equal(t, http.StatusCreated, code, "%v", ex)
				id, tok := ex["run_id"].(string), ex["token"].(string)
				resp, out := r.upload(id, tok, ciReport("github.com/acme/api", f...))
				require.Equal(t, http.StatusAccepted, resp.StatusCode, "%v", out)
				resp, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, nil)
				require.Equal(t, http.StatusOK, resp.StatusCode, "%v", v)
				return v
			}
			run(1, map[string]any{"ref": "refs/heads/main", "event_name": "push"})
			require.Zero(t, origin.calls, "asked for a run without a secret")
			// The code host named the default branch: other branches do not count.
			_, err := r.db.ExecContext(t.Context(), `INSERT INTO repository_branches (repository_id, name, branch_type, is_default, default_source)
				SELECT id, 'main', 'main', TRUE, 'provider' FROM assets WHERE tenant_id = $1 AND name = 'github.com/acme/api'
				ON CONFLICT (repository_id, name) DO UPDATE SET is_default = TRUE, default_source = 'provider'`, r.tenant.String())
			require.NoError(t, err)
			v := run(2, c.claims, ciFinding("AWS key", "aws-access-token", "critical", ctis.FindingTypeSecret, "deploy.env", 3))
			require.EqualValues(t, 1, v["summary"].(map[string]any)["blocking"], "%v", v)

			var branchOnly bool
			require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT branch_only FROM findings WHERE tenant_id = $1`, r.tenant.String()).Scan(&branchOnly))
			var tasks int
			require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1`, r.tenant.String()).Scan(&tasks))
			if c.raised {
				require.Equal(t, 1, tasks, "no rotation task")
				require.False(t, branchOnly, "not counted for the organization")
			} else {
				require.Zero(t, tasks, "a rotation task was opened")
				require.True(t, branchOnly, "counted for the organization")
			}
		})
	}
}
