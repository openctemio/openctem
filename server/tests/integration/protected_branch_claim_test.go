package integration

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// refClaimRig is a GitLab project whose default branch was renamed to trunk
// while nobody told the platform.
type refClaimRig struct {
	*ciRig
	cfg  *cirun.TrustConfig
	name string
	repo shared.ID
	run  int
}

func newRefClaimRig(t *testing.T) *refClaimRig {
	t.Helper()
	r := &refClaimRig{ciRig: newCIRigWith(t, cirunapp.Config{WebBaseURL: "https://console.example"}, func(d *cirunapp.Deps) {
		d.Ingester.(*ingest.Service).SetClosureSettings(autoClosing{})
	})}
	r.cfg = r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	host := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://"))
	r.name = host + "/acme/api"
	r.svc.SetGitLab(fakeMRTargets{tenant: r.tenant, host: host, target: "trunk"})
	return r
}

// scan runs a full scan of a ref, with what its token signs about the ref's
// protection, and returns what the verdict says.
func (r *refClaimRig) scan(t *testing.T, ref string, protected bool, f ...ctis.Finding) string {
	t.Helper()
	r.run++
	over := map[string]any{"job_id": fmt.Sprint(r.run), "pipeline_id": fmt.Sprint(900 + r.run), "ref_protected": fmt.Sprint(protected)}
	if strings.HasPrefix(ref, "refs/merge-requests/") {
		over["pipeline_source"] = "merge_request_event"
	}
	resp, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": r.tenant.String(),
		"id_token": r.idp.token(t, r.cfg.Audience, "acme/api", ref, fmt.Sprintf("%040d", r.run), over)})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("exchange %s: %d %v", ref, resp.StatusCode, ex)
	}
	run, tok := ex["run_id"].(string), ex["token"].(string)
	rep := ciReport(r.name, f...)
	rep.Metadata.CoverageType, rep.Tool = ctis.CoverageFull, toolWith("1.0.0", rulesA)
	if resp, out := r.upload(run, tok, rep); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, out)
	}
	resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
	if r.repo.IsZero() {
		if err := r.db.QueryRowContext(t.Context(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = $2`, r.tenant.String(), r.name).Scan(&r.repo); err != nil {
			t.Fatal(err)
		}
	}
	var codes []string
	reasons, _ := v["reasons"].([]any)
	for _, x := range reasons {
		m, _ := x.(map[string]any)
		codes = append(codes, fmt.Sprint(m["code"], " ", m["rule_id"], " ", m["message"]))
	}
	slices.Sort(codes)
	if b, ok := v["baseline"].(map[string]any); ok {
		delete(b, "set_at") // the time of the test
	}
	return fmt.Sprint(ref, ": ", v["verdict"], " ", v["summary"], " ", v["baseline"], " ", codes)
}

func (r *refClaimRig) state(t *testing.T, rule string) (status string, only bool) {
	t.Helper()
	if err := r.db.QueryRowContext(t.Context(), `SELECT status, branch_only FROM findings WHERE tenant_id = $1 AND rule_id = $2`, r.tenant.String(), rule).Scan(&status, &only); err != nil {
		t.Fatal(err)
	}
	return status, only
}

func (r *refClaimRig) branch(t *testing.T, name string) *branch.Branch {
	t.Helper()
	b, err := postgres.NewBranchRepository(r.db).GetByName(context.Background(), r.repo, name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b
}

// GitLab signs that the pushed branch is protected: what comes back there
// opens again and what is new there is listed, although nobody told the
// platform that the default branch was renamed to it. The gate's verdicts
// are the same as without the claim, the default branch does not move, and a
// scan of that branch closes no finding.
func TestProtectedClaim_CountsAndChangesNoVerdict(t *testing.T) {
	k, x, fresh := odFinding("go.k", 1), odFinding("go.back", 2), odFinding("go.fresh", 3)
	var verdicts [2][]string
	for i, protected := range []bool{false, true} {
		r := newRefClaimRig(t)
		say := func(s string) {
			verdicts[i] = append(verdicts[i], strings.ReplaceAll(s, strings.TrimSuffix(r.name, "/acme/api"), "HOST"))
		}
		say(r.scan(t, "main", protected, k, x))
		say(r.scan(t, "main", protected, k))
		if status, _ := r.state(t, "go.back"); status != "resolved" {
			t.Fatalf("setup: the finding is %s after a scan without it", status)
		}
		say(r.scan(t, "trunk", protected, k, x, fresh))
		say(r.scan(t, "trunk", protected, k, x, fresh))
		say(r.scan(t, "refs/merge-requests/7/head", false, k, x, fresh))
		say(r.scan(t, "topic", false, k, x))
		status, _ := r.state(t, "go.back")
		_, only := r.state(t, "go.fresh")
		if open := status != "resolved"; open != protected || only == protected {
			t.Errorf("protected=%v: the returned finding is %s, the new one branch only %v", protected, status, only)
		}
		if b := r.branch(t, "trunk"); b.IsProtected() != protected || b.IsDefault() || !r.branch(t, "main").IsDefault() {
			t.Errorf("protected=%v: trunk protected %v, default %v", protected, b.IsProtected(), b.IsDefault())
		}
		if r.branch(t, "main").IsProtected() {
			t.Error("the default branch took a claim's mark")
		}
		if !protected {
			continue
		}
		r.scan(t, "trunk", true, k)
		for _, rule := range []string{"go.back", "go.fresh"} {
			if status, _ := r.state(t, rule); status == "resolved" {
				t.Errorf("a scan of a branch only a claim marked closed %s", rule)
			}
		}
	}
	if !slices.Equal(verdicts[0], verdicts[1]) {
		for i := range verdicts[0] {
			if verdicts[0][i] != verdicts[1][i] {
				t.Errorf("the claim changed a verdict: without it %s WITH %s", verdicts[0][i], verdicts[1][i])
			}
		}
	}
}

// A later claim takes off only a mark that came from a claim; what a person
// said stays, both ways.
func TestProtectedClaim_KeepsAPersonsSetting(t *testing.T) {
	k := odFinding("go.k", 1)
	r := newRefClaimRig(t)
	ctx, repo := context.Background(), postgres.NewBranchRepository(r.db)
	r.scan(t, "main", true, k)
	r.scan(t, "trunk", true, k)
	if b := r.branch(t, "trunk"); !b.IsProtected() || b.ProtectedSource() != branch.ProtectedSourceClaim {
		t.Fatalf("protected %v by %q", b.IsProtected(), b.ProtectedSource())
	}
	r.scan(t, "trunk", false, k)
	if b := r.branch(t, "trunk"); b.IsProtected() || b.ProtectedSource() != "" {
		t.Fatalf("not taken off: protected %v by %q", b.IsProtected(), b.ProtectedSource())
	}
	for _, said := range []bool{true, false} {
		b := r.branch(t, "trunk")
		b.SetProtectedBy(said, branch.ProtectedSourceAdmin)
		if err := repo.Update(ctx, b); err != nil {
			t.Fatal(err)
		}
		r.scan(t, "trunk", !said, k)
		if b := r.branch(t, "trunk"); b.IsProtected() != said || b.ProtectedSource() != branch.ProtectedSourceAdmin {
			t.Fatalf("a person said %v, now %v by %q", said, b.IsProtected(), b.ProtectedSource())
		}
	}
	// A mark from before sources were kept is nobody's claim: it stays.
	if _, err := r.db.ExecContext(t.Context(), `UPDATE repository_branches SET is_protected = true, protected_source = NULL WHERE repository_id = $1 AND name = 'trunk'`, r.repo.String()); err != nil {
		t.Fatal(err)
	}
	r.scan(t, "trunk", false, k)
	if !r.branch(t, "trunk").IsProtected() {
		t.Error("a claim took off a mark it did not give")
	}
}
