package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The built-in gate policy warns: a high finding is reported as "would fail"
// and the run passes, and nothing a run does turns an organization to
// enforce. Only the frozen set keeps enforce: organizations the gate had
// already failed under the built-in enforce mode before 2026-12-18 (before
// the upgrade). The set never grows: an organization judged afterwards stays
// on warn. A saved organization mode wins either way. Each tenant reads only
// its own state.
func TestCIGate_BuiltinWarnExceptFrozenSet(t *testing.T) {
	r := newCIRig(t)
	ctx := context.Background()
	host := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://"))
	high := ciFinding("SQL injection", "go.sqli", "high", ctis.FindingTypeVulnerability, "db.go", 7)
	job := 0
	evaluate := func(tenant shared.ID, cfg *cirun.TrustConfig, project string) map[string]any {
		t.Helper()
		job++
		_, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": tenant.String(),
			"id_token": r.idp.token(t, cfg.Audience, project, "feature/x", strings.Repeat("9", 40), map[string]any{"job_id": strings.Repeat("w", job)})})
		id, _ := ex["run_id"].(string)
		tok, _ := ex["token"].(string)
		if id == "" {
			t.Fatalf("exchange: %v", ex)
		}
		if resp, out := r.upload(id, tok, ciReport(host+"/"+project, high)); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, out)
		}
		resp, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
		}
		return v
	}
	mode := func(v map[string]any) any {
		p, _ := v["policy"].(map[string]any)
		return p["mode"]
	}

	// An organization judged before the upgrade: its first verdict comes
	// from the built-in enforce mode (no reader wired yet).
	judgedCfg := r.trust(r.other, cirun.Rules{Owners: []string{"beta"}})
	if v := evaluate(r.other, judgedCfg, "beta/api"); v["verdict"] != "fail" || mode(v) != cirun.ModeEnforce {
		t.Fatalf("before the upgrade: %v %v", v["verdict"], mode(v))
	}

	// The runs and the organization date from before the cutoff: that is
	// what puts it in the frozen set (the rig runs now, so move them back).
	before := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	if _, err := r.db.ExecContext(ctx, `UPDATE ci_runs SET created_at = $2 WHERE tenant_id = $1`, r.other.String(), before); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(ctx, `UPDATE tenants SET created_at = $2 WHERE id = $1`, r.other.String(), before.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	r.svc.SetBuiltinVerdicts(r.repo)
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	for i := 0; i < 2; i++ {
		v := evaluate(r.tenant, cfg, "acme/app")
		if v["verdict"] != "pass" || v["would_fail"] != true || mode(v) != cirun.ModeWarn {
			t.Fatalf("not in the frozen set, run %d: verdict %v would_fail %v mode %v", i+1, v["verdict"], v["would_fail"], mode(v))
		}
	}
	if got := r.svc.BuiltinGatePolicy(ctx, r.tenant).Mode; got != cirun.ModeWarn {
		t.Fatalf("built-in policy shown to an organization outside the frozen set: %q", got)
	}
	// The organization in the frozen set keeps enforce; the warn verdicts of
	// the first tenant do not add it, nor does its enforce verdict add the first.
	if v := evaluate(r.other, judgedCfg, "beta/api"); v["verdict"] != "fail" || mode(v) != cirun.ModeEnforce {
		t.Fatalf("frozen set: %v %v", v["verdict"], mode(v))
	}
	if got := r.svc.BuiltinGatePolicy(ctx, r.other).Mode; got != cirun.ModeEnforce {
		t.Fatalf("built-in policy of the frozen set: %q", got)
	}
	// A saved organization mode wins: enforce is one save away.
	enforce := cirun.ModeEnforce
	if _, err := r.svc.CreateGatePolicy(ctx, r.tenant, cirunapp.GatePolicyInput{ScopeType: cirun.ScopeTenant, Mode: enforce},
		cirunapp.Actor{Email: "admin@acme.test"}); err != nil {
		t.Fatal(err)
	}
	if v := evaluate(r.tenant, cfg, "acme/app"); v["verdict"] != "fail" || mode(v) != cirun.ModeEnforce {
		t.Fatalf("saved enforce: %v %v", v["verdict"], mode(v))
	}
	// A verdict under the organization's own enforce policy is not a verdict
	// of the built-in mode.
	if got := r.svc.BuiltinGatePolicy(ctx, r.tenant).Mode; got != cirun.ModeWarn {
		t.Fatalf("built-in after a saved-policy verdict: %q", got)
	}
}
