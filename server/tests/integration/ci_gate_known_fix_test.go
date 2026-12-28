package integration

// The gate setting "block only when a fix is known", judged on findings that
// arrive as a scanner reports them: uploaded by a run and stored by the ingest
// worker, never written into the table by hand.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

func TestCIGateFixableOnly_ThroughIngest(t *testing.T) {
	lib := func(name, version, cve, advice string, fixed ...string) ctis.Finding {
		f := ctis.Finding{AssetRef: "repo", Type: ctis.FindingTypeVulnerability, Title: name + ": " + cve,
			Severity: ctis.SeverityHigh, RuleID: cve, Location: &ctis.FindingLocation{Path: "requirements.txt"},
			Vulnerability: &ctis.VulnerabilityDetails{IDs: cveIDsOf(cve), PackageName: name,
				PURL: "pkg:pypi/" + name + "@" + version, InstalledVersion: version, FixedVersions: fixed}}
		if advice != "" {
			f.Remediation = &ctis.Remediation{Recommendation: advice}
		}
		return f
	}
	for _, tc := range []struct {
		name    string
		finding ctis.Finding
		blocks  bool
		says    string
	}{
		{"a newer version", lib("alib", "8.0.0", "CVE-2031-10001", "", "9.0.1"), true, "9.0.1"},
		{"only the advice names it", lib("blib", "8.0.0", "CVE-2031-10002", "Upgrade blib to 9.0.1"), true, "9.0.1"},
		{"another release line", lib("clib", "4.1.0", "CVE-2031-10003", "", "3.2.9", "5.0.2"), true, "5.0.2"},
		{"the installed version", lib("dlib", "8.0.0", "CVE-2031-10004", "", "8.0.0"), false, "not known"},
		{"an older version", lib("elib", "8.0.0", "CVE-2031-10005", "Upgrade elib to 7.2.1", "7.2.1"), false, "not known"},
		{"nothing reported", lib("flib", "8.0.0", "CVE-2031-10006", ""), false, "not known"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCIRig(t)
			on, off := true, false
			if _, err := r.svc.CreateGatePolicy(t.Context(), r.tenant, cirunapp.GatePolicyInput{ScopeType: cirun.ScopeTenant,
				Mode: cirun.ModeEnforce, FailOnSeverity: "high", FixableOnly: &on, NewFindingsOnly: &off, BaselineOnFirstRun: &off},
				cirunapp.Actor{Email: "admin@acme.test"}); err != nil {
				t.Fatal(err)
			}
			cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
			code, ex := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "acme/api", "main", strings.Repeat("6", 40), nil))
			if code != http.StatusCreated {
				t.Fatalf("exchange: %d %v", code, ex)
			}
			run, token := ex["run_id"].(string), ex["token"].(string)
			rep := ciReport(strings.ToLower(strings.TrimPrefix(r.idp.url, "https://"))+"/acme/api", tc.finding)
			rep.Tool = &ctis.Tool{Name: "trivy", Techniques: []ctis.Technique{ctis.TechniqueSCA}}
			if resp, out := r.upload(run, token, rep); resp.StatusCode != http.StatusAccepted {
				t.Fatalf("upload: %d %v", resp.StatusCode, out)
			}
			_, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", token, nil)
			if got := v["verdict"] == "fail"; got != tc.blocks {
				t.Fatalf("blocks = %v, want %v: %v", got, tc.blocks, v)
			}
			reasons, _ := v["reasons"].([]any)
			found := false
			for _, x := range reasons {
				if m, _ := x.(map[string]any); m["package"] != nil {
					found = true
					if msg, _ := m["message"].(string); !strings.Contains(msg, tc.says) || strings.Contains(msg, "no fix") {
						t.Fatalf("message %q, want %q", msg, tc.says)
					}
				}
			}
			if !found {
				t.Fatalf("no line for the library: %v", reasons)
			}
		})
	}
}
