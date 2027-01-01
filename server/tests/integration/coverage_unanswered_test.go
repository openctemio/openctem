package integration

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
)

// A finding closes by absence only when its check got an answer. The run log
// of the job names the checks that got none, by host.
func TestCoverage_AFindingStaysOpenWhenItsCheckGotNoAnswer(t *testing.T) {
	const app = "https://app.example.com"
	group := "cluster-" + strings.Repeat("0a", 32)
	for name, c := range map[string]struct {
		runLog string // a member of metadata.run_log
		closes bool
		reason string
	}{
		"a sensor that does not say":        {runLog: `{}`, closes: true},
		"every check was answered":          {runLog: `{"checks_not_run":[]}`, closes: true},
		"its check got no answer":           {runLog: `{"checks_not_run":[{"check":"high-template","hosts":["other.example.com","app.example.com"]}],"checks_not_run_total":2}`, reason: "check_unanswered"},
		"its check got none on other hosts": {runLog: `{"checks_not_run":[{"check":"high-template","hosts":["other.example.com"]}],"checks_not_run_total":1}`, closes: true},
		"another check got no answer":       {runLog: `{"checks_not_run":[{"check":"other","hosts":["app.example.com"]}],"checks_not_run_total":1}`, closes: true},
		"the list was cut":                  {runLog: `{"checks_not_run":[{"check":"other","hosts":["app.example.com"]}],"checks_not_run_total":9}`, reason: "check_unanswered"},
		"its check could not be sent":       {runLog: `{"checks_not_run":[{"check":"high-template"}],"checks_not_run_total":1}`, reason: "check_not_sent"},
		"another check could not be sent":   {runLog: `{"checks_not_run":[{"check":"other"}],"checks_not_run_total":1}`, closes: true},
		// Joined templates: which ones is not known, so it may be any check
		// that is not named as run.
		"a group got no answer":                {runLog: `{"checks":["other"],"checks_not_run":[{"check":"` + group + `","hosts":["app.example.com"]}],"checks_not_run_total":1}`, reason: "check_unanswered"},
		"a group got no answer on other hosts": {runLog: `{"checks_not_run":[{"check":"` + group + `","hosts":["other.example.com"]}],"checks_not_run_total":1}`, closes: true},
		"a group got none, its check ran":      {runLog: `{"checks":["high-template"],"checks_not_run":[{"check":"` + group + `","hosts":["app.example.com"]}],"checks_not_run_total":1}`, closes: true},
		"the list cannot be read":              {runLog: `{"checks_not_run":"x"}`, reason: "check_unanswered"},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := newBindingV2Rig(t)
			// Off while the reports arrive: the run is judged once, below.
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveOff, ingest.DefaultBlindingGuard())
			tn := r.newTenant("nuclei")
			first := r.checksCommand(tn, "", nil, nil, nil, app)
			r.sendChecks(tn, first, ctis.CoverageFull, map[string]string{"a": app}, map[string]string{"high-template": "a"})
			next := r.checksCommand(tn, "", nil, nil, nil, app)
			if _, err := r.db.ExecContext(t.Context(), `UPDATE commands SET result = result || jsonb_build_object('metadata', jsonb_build_object('run_log', $2::jsonb)) WHERE id = $1`,
				next.String(), c.runLog); err != nil {
				t.Fatal(err)
			}
			r.sendChecks(tn, next, ctis.CoverageFull, nil, nil)
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
			if out := r.svc.EvaluateCommandCoverage(t.Context(), tn.tenant, next); out.Reason != "eligible" {
				t.Fatalf("the run was not judged: %s", out.Reason)
			}
			status, observation := r.checksStatus(tn, "high-template")
			if closed := status == "resolved"; closed != c.closes {
				t.Fatalf("status %s, want closed = %v", status, c.closes)
			}
			if observation != "present" {
				t.Errorf("observation %s", observation)
			}
			var notes int
			if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND source = $2 AND message LIKE '%stays open%'`,
				tn.tenant.String(), c.reason).Scan(&notes); err != nil {
				t.Fatal(err)
			}
			if want := c.reason != ""; (notes == 1) != want {
				t.Errorf("%d timeline entries", notes)
			}
		})
	}
}

// A confined sensor sends only web checks. Its run closes nothing that a check
// of another kind found, also when it lists what it did not send: a check it
// names nowhere has no result. The kind is the directory of the template.
func TestCoverage_AConfinedSensorClosesOnlyWhatAWebCheckFound(t *testing.T) {
	const app = "https://app.example.com"
	for name, c := range map[string]struct {
		template string
		open     bool // the sensor is not confined
		gone     bool // the job names no sensor any more
		runLog   string
		reason   string // "" closes
	}{
		"a web check":                {template: "http/cves/2021/x.yaml"},
		"a check of another port":    {template: "network/cves/2011/x.yaml", reason: "check_not_sent"},
		"a certificate check":        {template: "ssl/x.yaml", reason: "check_not_sent"},
		"a script":                   {template: "javascript/x.yaml", reason: "check_not_sent"},
		"an unknown directory":       {template: "something/x.yaml", reason: "checks_unknown"},
		"no path":                    {reason: "checks_unknown"},
		"another port, not confined": {template: "network/x.yaml", open: true},
		// The sensor lists what it did not send, and this check is not on it:
		// a web check must also be on the list of what ran.
		"told, a web check":            {template: "http/x.yaml", runLog: `{"checks_not_run":[]}`, reason: "checks_unknown"},
		"told, a web check that ran":   {template: "http/x.yaml", runLog: `{"checks":["high-template"],"checks_not_run":[]}`},
		"told, another port":           {template: "network/x.yaml", runLog: `{"checks_not_run":[]}`, reason: "check_not_sent"},
		"told, a certificate check":    {template: "ssl/x.yaml", runLog: `{"checks_not_run":[]}`, reason: "check_not_sent"},
		"told, a name check":           {template: "dns/x.yaml", runLog: `{"checks_not_run":[]}`, reason: "check_not_sent"},
		"told, a script":               {template: "javascript/x.yaml", runLog: `{"checks":["other"],"checks_not_run":[{"check":"other-port"}],"checks_not_run_total":1}`, reason: "check_not_sent"},
		"told, an unknown directory":   {template: "something/x.yaml", runLog: `{"checks_not_run":[]}`, reason: "checks_unknown"},
		"told, no path":                {runLog: `{"checks_not_run":[]}`, reason: "checks_unknown"},
		"told, listed as run":          {template: "network/x.yaml", runLog: `{"checks":["high-template"],"checks_not_run":[]}`},
		"told, own template, run":      {runLog: `{"checks":["high-template"],"checks_not_run":[]}`},
		"told, listed as run and not":  {template: "network/x.yaml", runLog: `{"checks":["high-template"],"checks_not_run":[{"check":"high-template"}],"checks_not_run_total":1}`, reason: "check_not_sent"},
		"told, the run list is broken": {template: "network/x.yaml", runLog: `{"checks":"x","checks_not_run":[]}`, reason: "check_not_sent"},
		"not told, listed as run":      {template: "network/x.yaml", runLog: `{"checks":["high-template"]}`, reason: "check_not_sent"},
		// A sensor that is gone may have been confined.
		"no sensor, another port": {template: "network/x.yaml", open: true, gone: true, reason: "check_not_sent"},
		"no sensor, a web check":  {template: "http/x.yaml", open: true, gone: true},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := newBindingV2Rig(t)
			// Off while the reports arrive: the run is judged once, below.
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveOff, ingest.DefaultBlindingGuard())
			tn := r.newTenant("nuclei")
			first := r.checksCommand(tn, "", nil, nil, nil, app)
			r.sendChecks(tn, first, ctis.CoverageFull, map[string]string{"a": app}, map[string]string{"high-template": "a"})
			next := r.checksCommand(tn, "", nil, nil, nil, app)
			run := func(q string, args ...any) {
				t.Helper()
				if _, err := r.db.ExecContext(t.Context(), q, args...); err != nil {
					t.Fatal(err)
				}
			}
			run(`UPDATE findings SET template_path = NULLIF($2, '') WHERE tenant_id = $1`, tn.tenant.String(), c.template)
			if !c.open {
				run(`UPDATE sensors SET reported_capabilities = ARRAY['net.confined@1'] WHERE id = (SELECT sensor_id FROM commands WHERE id = $1)`, next.String())
			}
			if c.runLog != "" {
				run(`UPDATE commands SET result = result || jsonb_build_object('metadata', jsonb_build_object('run_log', $2::jsonb)) WHERE id = $1`, next.String(), c.runLog)
			}
			r.sendChecks(tn, next, ctis.CoverageFull, nil, nil)
			if c.gone {
				run(`UPDATE commands SET sensor_id = NULL WHERE id = $1`, next.String())
			}
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
			if out := r.svc.EvaluateCommandCoverage(t.Context(), tn.tenant, next); out.Reason != "eligible" {
				t.Fatalf("the run was not judged: %s", out.Reason)
			}
			status, _ := r.checksStatus(tn, "high-template")
			if closed := status == "resolved"; closed != (c.reason == "") {
				t.Fatalf("status %s, want kept open for %q", status, c.reason)
			}
			var notes int
			if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND source = $2`,
				tn.tenant.String(), c.reason).Scan(&notes); err != nil {
				t.Fatal(err)
			}
			if (notes == 1) != (c.reason != "") {
				t.Errorf("%d timeline entries for %q", notes, c.reason)
			}
		})
	}
}
