package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A job that did one scan never counts for another one its tool can do:
// neither in Coverage, nor in the gate, nor for a scan that failed before.
func TestCIWhatARunScanned(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}, Refs: []string{"main"}})
	const sha = "7777777777777777777777777777777777777777"
	repoName := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://")) + "/acme/api"
	join := func(pipeline, job, attempt string, aggregate bool) (string, string) {
		t.Helper()
		resp, out := r.post("/api/v1/ci/oidc/exchange", "", map[string]any{"tenant_id": r.tenant.String(), "aggregate": aggregate,
			"id_token": r.idp.token(t, cfg.Audience, "acme/api", "main", sha, map[string]any{"pipeline_id": pipeline, "job_id": job, "run_attempt": attempt})})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("exchange: %d %v", resp.StatusCode, out)
		}
		return out["run_id"].(string), out["token"].(string)
	}
	scan := func(run, token string, techniques ...ctis.Technique) {
		t.Helper()
		rep := ciReport(repoName)
		rep.Tool = &ctis.Tool{Name: "trivy", Version: "0.60.0", Techniques: techniques}
		if resp, out := r.upload(run, token, rep); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, out)
		}
	}
	judge := func(run, token string, caps ...map[string]string) map[string]any {
		t.Helper()
		resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", token, map[string]any{"capabilities": caps})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
		}
		return v
	}
	sca := func() cirun.CoverageState {
		t.Helper()
		cov, err := r.svc.Coverage(ctx, r.tenant, cirunapp.CoverageInput{})
		if err != nil || len(cov.Items) != 1 {
			t.Fatalf("coverage: %+v %v", cov, err)
		}
		for _, c := range cov.Items[0].Capabilities {
			if c.Capability == cirun.CapabilitySCA {
				return c.State
			}
		}
		return ""
	}

	// A shared run without a stated technique: a note, Coverage does not know.
	run, tok := join("5001", "1", "1", true)
	var asset string
	if err := r.db.QueryRowContext(ctx, `SELECT repository_asset_id::text FROM ci_runs WHERE id = $1`, run).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.SetExpectation(ctx, r.tenant, shared.MustIDFromString(asset), []string{"sca"}, cirunapp.Actor{Email: "admin@acme.test"}); err != nil {
		t.Fatal(err)
	}
	scan(run, tok)
	if v := judge(run, tok); v["verdict"] != "pass" || !hasReason(v, cirun.ReasonCapabilityNotStated) {
		t.Fatalf("not stated: %v", v)
	}
	if s := sca(); s != cirun.CoverageUnknown {
		t.Fatalf("not stated: sca %q", s)
	}

	// The next pipeline states IaC: SCA was not done.
	run, tok = join("5002", "1", "1", true)
	scan(run, tok, ctis.TechniqueIaC)
	if v := judge(run, tok); !hasReason(v, cirun.ReasonMissingCapability) || (v["verdict"] != "fail" && v["would_fail"] != true) {
		t.Fatalf("iac only: %v", v)
	}
	if s := sca(); s != cirun.CoverageNever {
		t.Fatalf("iac only: sca %q", s)
	}

	// Jobs with runs of their own: a note while the other may still come, and
	// Coverage keeps the gap when none does.
	run, tok = join("5003", "1", "1", false)
	scan(run, tok, ctis.TechniqueIaC)
	if v := judge(run, tok); v["verdict"] != "pass" || !hasReason(v, cirun.ReasonCapabilityNotSeenYet) {
		t.Fatalf("separate, iac first: %v", v)
	}
	if s := sca(); s != cirun.CoverageNever {
		t.Fatalf("separate, iac only: sca %q", s)
	}
	run, tok = join("5003", "2", "1", false)
	scan(run, tok, ctis.TechniqueSCA)
	if v := judge(run, tok); v["verdict"] != "pass" || hasReason(v, cirun.ReasonCapabilityNotSeenYet) || hasReason(v, cirun.ReasonMissingCapability) {
		t.Fatalf("separate, sca: %v", v)
	}
	if s := sca(); s != cirun.CoverageFresh {
		t.Fatalf("separate, sca: %q", s)
	}
}
