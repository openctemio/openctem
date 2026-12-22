package integration

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The job prints the verdict it gets. A public repository's job gets the same
// decision and counts as a private one's, without the details of problems that
// were there before.
func TestCIJobVerdictOfAPublicRepository(t *testing.T) {
	decision := map[string]string{}
	for _, visibility := range []string{"private", "public"} {
		r := newProviderRig(t)
		cfg := r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})
		judge := func(over map[string]any, f ...ctis.Finding) map[string]any {
			t.Helper()
			base := map[string]any{"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
				"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77", "actor": "dev",
				"run_attempt": "1", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
				"repository_visibility": visibility, "jti": shared.NewID().String()}
			code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, base, over), nil)
			require.Equal(t, http.StatusCreated, code, "%v", ex)
			run, tok := ex["run_id"].(string), ex["token"].(string)
			resp, out := r.upload(run, tok, ciReport("github.com/acme/api", f...))
			require.Equal(t, http.StatusAccepted, resp.StatusCode, "%v", out)
			resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, "%v", v)
			return v
		}
		old := ciFinding("OLD-SECRET", "rule.old", "critical", ctis.FindingTypeSecret, "deploy/prod.env", 3)
		judge(map[string]any{"ref": "refs/heads/main", "event_name": "push", "sha": "1111111111111111111111111111111111111111", "run_id": "1"}, old)
		v := judge(map[string]any{"ref": "refs/pull/5/merge", "base_ref": "main", "event_name": "pull_request",
			"sha": "2222222222222222222222222222222222222222", "run_id": "2"}, old,
			ciFinding("NEW-SQLI", "rule.new", "high", ctis.FindingTypeVulnerability, "db/new.go", 7))
		b, err := json.Marshal(v)
		require.NoError(t, err)
		require.Contains(t, string(b), "NEW-SQLI")
		if visibility == "public" {
			require.NotContains(t, string(b), "OLD-SECRET")
			require.NotContains(t, string(b), "deploy/prod.env")
		} else {
			require.Contains(t, string(b), "deploy/prod.env")
		}
		d, err := json.Marshal([]any{v["verdict"], v["would_fail"], v["summary"]})
		require.NoError(t, err)
		decision[visibility] = string(d)
	}
	require.Equal(t, decision["private"], decision["public"])
}
