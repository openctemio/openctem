package integration

import (
	"context"
	"net/http"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A CI job decides what it scanned; the platform decides what that proves.
// Its "full" claim marks a branch's occurrences fixed only on the default
// branch or on a branch the repository marks protected (never by its name).
// A partial or diff scan never marks anything fixed, and a CI upload never
// changes the canonical finding's status
// (docs/architecture/branch-only-findings.md).
func TestCIProtectedBranchCoverageTrust(t *testing.T) {
	r := newProviderRig(t)
	ctx := context.Background()
	cfg := r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})
	base := map[string]any{
		"iss": cirun.GitHubIssuer, "aud": cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
		"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77",
		"actor": "dev", "run_attempt": "1", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
		"job_workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
	}
	const sha = "3333333333333333333333333333333333333333"
	runN := 0
	push := func(branch string) (string, string) {
		t.Helper()
		runN++
		o := map[string]any{"jti": shared.NewID().String(), "ref": "refs/heads/" + branch, "event_name": "push",
			"sha": sha, "run_id": string(rune('a' + runN))}
		code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, base, o), nil)
		if code != http.StatusCreated {
			t.Fatalf("exchange %s: %d %v", branch, code, ex)
		}
		return ex["run_id"].(string), ex["token"].(string)
	}
	scan := func(branch string, coverage ctis.CoverageType, f ...ctis.Finding) {
		t.Helper()
		run, tok := push(branch)
		rep := ciReport("github.com/acme/api", f...)
		rep.Metadata.CoverageType = coverage
		if resp, out := r.upload(run, tok, rep); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload %s: %d %v", branch, resp.StatusCode, out)
		}
		if resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate %s: %d %v", branch, resp.StatusCode, v)
		}
	}
	// state is the occurrence status of the repository's one finding on a branch.
	state := func(branch string) string {
		t.Helper()
		var s string
		if err := r.db.QueryRowContext(ctx, `SELECT o.status FROM finding_branch_occurrences o
			JOIN repository_branches b ON b.id = o.branch_id
			JOIN assets a ON a.id = b.repository_id
			WHERE a.tenant_id = $1 AND a.name = 'github.com/acme/api' AND b.name = $2`,
			r.tenant.String(), branch).Scan(&s); err != nil {
			t.Fatalf("occurrence on %s: %v", branch, err)
		}
		return s
	}
	vuln := ciFinding("SQL injection", "go.sqli", "high", ctis.FindingTypeVulnerability, "db.go", 7)

	scan("release/1.x", ctis.CoverageFull, vuln)
	scan("release/2.x", ctis.CoverageFull, vuln)
	if _, err := r.db.ExecContext(ctx, `UPDATE repository_branches b SET is_protected = true
		FROM assets a WHERE a.id = b.repository_id AND a.tenant_id = $1 AND b.name = 'release/1.x'`, r.tenant.String()); err != nil {
		t.Fatal(err)
	}

	// A branch named like a release line, not protected: its "full" claim
	// is treated as partial and marks nothing fixed.
	scan("release/2.x", ctis.CoverageFull)
	if s := state("release/2.x"); s != "open" {
		t.Fatalf("a job on a branch that is not protected marked its occurrence %s", s)
	}
	// A partial (diff) scan of the protected branch marks nothing fixed.
	scan("release/1.x", ctis.CoveragePartial)
	scan("release/1.x", ctis.CoverageIncremental)
	if s := state("release/1.x"); s != "open" {
		t.Fatalf("a partial scan of the protected branch marked its occurrence %s", s)
	}
	// A whole-repository scan of the protected branch marks it fixed there.
	scan("release/1.x", ctis.CoverageFull)
	if s := state("release/1.x"); s != "auto_fixed" {
		t.Fatalf("a full scan of the protected branch left its occurrence %s", s)
	}
	if s := state("release/2.x"); s != "open" {
		t.Fatalf("the protected branch's scan touched another branch: %s", s)
	}
	// The canonical finding is not closed by a CI upload.
	var status string
	if err := r.db.QueryRowContext(ctx, `SELECT f.status FROM findings f JOIN assets a ON a.id = f.asset_id
		WHERE a.tenant_id = $1 AND a.name = 'github.com/acme/api'`, r.tenant.String()).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status == "resolved" {
		t.Fatal("a CI upload resolved the canonical finding")
	}
}
