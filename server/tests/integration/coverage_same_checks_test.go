package integration

// A run closes a finding only when it repeated, at the same place, the check
// that found it (sameChecksSQL, ingestreport.PlaceCovered).

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const sameChecksDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func (r *v2Rig) checksCommand(tn v2Tenant, profileID string, config, extra, applied map[string]any, targets ...string) shared.ID {
	r.t.Helper()
	id := shared.NewID()
	payload := map[string]any{"scanner": "nuclei", "targets": targets, "config": config, "scanner_config": config}
	for k, v := range extra {
		payload[k] = v
	}
	if profileID != "" {
		scanID := shared.NewID()
		if _, err := r.db.ExecContext(r.t.Context(), `INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets, profile_id)
			VALUES ($1, $2, $3, 'single', 'nuclei', ARRAY[$4], $5)`, scanID.String(), tn.tenant.String(), "scan-"+scanID.String(), targets[0], profileID); err != nil {
			r.t.Fatal(err)
		}
		payload["scan_id"] = scanID.String()
	}
	body, _ := json.Marshal(payload)
	var outcomes []map[string]any
	for _, t := range targets {
		outcomes = append(outcomes, map[string]any{"target": t, "state": "done"})
	}
	res := map[string]any{"exit_code": 0, "target_outcomes": outcomes}
	if applied != nil {
		eff := map[string]any{}
		for k, v := range applied {
			eff[k] = map[string]any{"value": v, "source": "tenant"}
		}
		res["metadata"] = map[string]any{"effective_settings": eff}
	}
	result, _ := json.Marshal(res)
	if _, err := r.db.ExecContext(r.t.Context(), `INSERT INTO commands (id, tenant_id, sensor_id, type, priority, payload, status, result, created_at, expires_at, completed_at)
		VALUES ($1, $2, $3, 'scan', 'normal', $4, 'completed', $5, NOW(), NOW() + interval '1 hour', NOW())`,
		id.String(), tn.tenant.String(), tn.sensor.String(), string(body), string(result)); err != nil {
		r.t.Fatal(err)
	}
	return id
}

func (r *v2Rig) sendChecks(tn v2Tenant, cmd shared.ID, cov ctis.CoverageType, assets, findings map[string]string) {
	r.t.Helper()
	seg := webSegment("nuclei", assets, findings)
	seg.Metadata.CoverageType = cov
	seg.Tool.Content = []ctis.ToolContent{{Name: "nuclei-templates", Version: "v10.5.1", SHA256: sameChecksDigest}}
	for i := range seg.Findings {
		// Every finding names a template of the release, as the sensor does.
		rid := "r" + seg.Findings[i].RuleID
		seg.Rules = append(seg.Rules, ctis.Rule{ID: rid, RuleID: seg.Findings[i].RuleID, Name: seg.Findings[i].RuleID, ContentSHA256: sameChecksDigest})
		seg.Findings[i].RuleRef = rid
	}
	r.sendWhole(tn, r.openAs(tn, shared.NewID().String(), "worker", &cmd, seg), seg)
}

func (r *v2Rig) checksStatus(tn v2Tenant, rule string) (status, observation string) {
	r.t.Helper()
	if err := r.db.QueryRowContext(r.t.Context(), `SELECT status, observation_state FROM findings WHERE tenant_id = $1 AND rule_id = $2`,
		tn.tenant.String(), rule).Scan(&status, &observation); err != nil {
		r.t.Fatal(err)
	}
	return status, observation
}

func TestCoverage_ClosesOnlyWhenTheSameChecksRanAgain(t *testing.T) {
	const app = "https://app.example.com"
	const other = "https://app.example.com:8443"
	type m = map[string]any
	own := func(hash string) m {
		return m{"custom_templates": []m{{"id": "x", "name": "own.yaml", "template_type": "nuclei", "content_hash": hash}}}
	}
	cases := []struct {
		name                                  string
		profile, firstProfile, imported, seen bool
		firstTargets, targets                 []string
		firstConfig, config                   m
		firstExtra, extra                     m
		firstApplied, applied                 m
		coverage                              ctis.CoverageType
		closes                                bool
		reason, severity                      string
	}{
		{name: "the same settings", closes: true},
		{name: "the same settings, another pace", firstConfig: m{"rate_limit": 10}, config: m{"rate_limit": 150}, closes: true},
		{name: "a shorter timeout", firstConfig: m{"timeout": 10}, config: m{"timeout": 1}, reason: "checks_changed"},
		{name: "a longer timeout", firstConfig: m{"timeout": 9}, config: m{"timeout": 10}, closes: true},
		{name: "fewer retries", firstConfig: m{"retries": 3}, config: m{"retries": 1}, reason: "checks_changed"},
		{name: "a longer timeout but fewer retries", firstConfig: m{"timeout": 5, "retries": 3}, config: m{"timeout": 10, "retries": 1}, reason: "checks_changed"},
		{name: "a timeout only one job names", config: m{"timeout": 5}, reason: "checks_unknown"},
		{name: "an unreadable timeout", firstConfig: m{"timeout": 5}, config: m{"timeout": "short"}, reason: "checks_unknown"},
		{name: "the sensor applied a shorter timeout", firstConfig: m{"timeout": 10}, config: m{"timeout": 10}, firstApplied: m{"timeout": 10}, applied: m{"timeout": 2}, reason: "checks_changed"},
		{name: "the sensor applied the same timeout", firstConfig: m{"timeout": 5}, config: m{"timeout": 3}, firstApplied: m{"timeout": 5}, applied: m{"timeout": 5}, closes: true},
		{name: "the same own template", firstExtra: own("a1"), extra: own("a1"), closes: true},
		{name: "a severity filter", config: m{"severity": []string{"critical"}}, reason: "checks_changed"},
		{name: "a tag filter", config: m{"tags": []string{"wordpress"}}, reason: "checks_changed"},
		{name: "an excluded tag", config: m{"exclude_tags": []string{"exposure"}}, reason: "checks_changed"},
		{name: "one other check by id", config: m{"template_ids": []string{"other-check"}}, reason: "checks_changed"},
		{name: "the same profile with narrower settings", profile: true, config: m{"severity": []string{"critical"}}, reason: "checks_changed"},
		{name: "another profile", firstProfile: true, reason: "checks_changed"},
		{name: "the own template is no longer sent", firstExtra: own("a1"), reason: "checks_changed"},
		{name: "the own template was edited", firstExtra: own("a1"), extra: own("b2"), reason: "checks_changed"},
		{name: "a path was excluded", extra: m{"web_scope": m{"deny_paths": []string{"/admin"}}}, reason: "checks_changed"},
		{name: "a setting this code does not know", extra: m{"something_new": true}, reason: "checks_changed"},
		{name: "another intensity", firstExtra: m{"context": m{"intensity": "intrusive"}}, extra: m{"context": m{"intensity": "active"}}, reason: "checks_changed"},
		{name: "another depth, no word lists", firstExtra: m{"context": m{"depth": "deep"}}, extra: m{"context": m{"depth": "standard"}}, reason: "checks_changed"},
		{name: "the standard depth, once by default", extra: m{"context": m{"depth": "standard"}}, closes: true},
		{name: "context that says nothing about checks", firstExtra: m{"context": m{"run": "1", "dispatch_warnings": []string{"x"}}}, extra: m{"context": m{"run": "2"}}, closes: true},
		{name: "the older settings member differs beside the same settings", firstConfig: m{"tags": []string{"a"}}, config: m{"tags": []string{"a"}},
			extra: m{"scanner_config": m{"tags": []string{"a"}, "severity": []string{"critical"}}}, reason: "checks_changed"},
		{name: "the older settings member, another pace", firstConfig: m{"tags": []string{"a"}}, config: m{"tags": []string{"a"}},
			extra: m{"scanner_config": m{"tags": []string{"a"}, "rate_limit": 5}}, closes: true},
		{name: "the older settings member, only a pace", firstExtra: m{"scanner_config": nil}, extra: m{"scanner_config": m{"rate_limit": 5}}, closes: true},
		{name: "a login setting was removed", firstConfig: m{"auth_profile": "a"}, reason: "checks_changed"},
		{name: "a setting of the organization changed", firstApplied: m{"exclude_tags": []string{}}, applied: m{"exclude_tags": []string{"exposure"}}, reason: "checks_changed"},
		{name: "only the pace the sensor applied changed", firstApplied: m{"rate_limit": 10}, applied: m{"rate_limit": 20}, closes: true},
		{name: "only one run says what it applied", applied: m{"exclude_tags": []string{}}, reason: "checks_unknown"},
		{name: "another port of the host", firstTargets: []string{app, other}, targets: []string{other}, reason: "place_not_covered"},
		{name: "an informational finding, the same settings", severity: "none", firstConfig: m{"severity": []string{"info"}}, config: m{"severity": []string{"info"}}, closes: true},
		{name: "an informational finding, other severities", severity: "none", firstConfig: m{"severity": []string{"info"}}, config: m{"severity": []string{"critical", "high", "medium", "low"}}, reason: "checks_changed"},
		{name: "a partial run that does not say what it left out", coverage: ctis.CoveragePartial},
		{name: "a finding without a job", imported: true},
		{name: "a finding without a job, its asset seen again", imported: true, seen: true, reason: "checks_unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			r, _ := newBindingV2Rig(t)
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
			tn := r.newTenant("nuclei")
			profile := ""
			if c.profile || c.firstProfile {
				profile = r.scanProfile(tn, "p")
			}
			or := func(v, d []string) []string {
				if v == nil {
					return d
				}
				return v
			}
			first := r.checksCommand(tn, profile, c.firstConfig, c.firstExtra, c.firstApplied, or(c.firstTargets, []string{app})...)
			r.sendChecks(tn, first, ctis.CoverageFull, map[string]string{"a": app}, map[string]string{"high-template": "a"})
			if c.severity != "" {
				// The scanner's "info" is stored as "none".
				if _, err := r.db.ExecContext(t.Context(), `UPDATE findings SET severity = $2 WHERE tenant_id = $1`, tn.tenant.String(), c.severity); err != nil {
					t.Fatal(err)
				}
			}
			if c.imported {
				if _, err := r.db.ExecContext(t.Context(), `UPDATE findings SET scan_id = 'import-1' WHERE tenant_id = $1`, tn.tenant.String()); err != nil {
					t.Fatal(err)
				}
			}
			cov := c.coverage
			if cov == "" {
				cov = ctis.CoverageFull
			}
			if c.firstProfile {
				profile = ""
			}
			// Twice: the reason is written once.
			for range 2 {
				next := r.checksCommand(tn, profile, c.config, c.extra, c.applied, or(c.targets, []string{app})...)
				var assets map[string]string
				if c.seen {
					assets = map[string]string{"a": app}
				}
				r.sendChecks(tn, next, cov, assets, nil)
				r.svc.EvaluateCommandCoverage(ctx, tn.tenant, next)
			}
			status, observation := r.checksStatus(tn, "high-template")
			if closed := status == "resolved"; closed != c.closes {
				t.Fatalf("status %s, want closed = %v", status, c.closes)
			}
			if observation != "present" {
				t.Errorf("observation %s: a finding that was not checked again is not \"no longer seen\"", observation)
			}
			var proposals int
			if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_closure_proposals WHERE tenant_id = $1`, tn.tenant.String()).Scan(&proposals); err != nil {
				t.Fatal(err)
			}
			if proposals != 0 {
				t.Errorf("%d closure proposals, want none", proposals)
			}
			if c.reason == "" {
				return
			}
			var notes int
			if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND source = $2 AND message LIKE '%stays open%'`,
				tn.tenant.String(), c.reason).Scan(&notes); err != nil {
				t.Fatal(err)
			}
			if notes != 1 {
				t.Errorf("%d timeline entries with reason %s, want one", notes, c.reason)
			}
		})
	}
}

// A critical finding is proposed to a person, by the same rule: a run with
// other checks proposes nothing.
func TestCoverage_ProposesOnlyWhenTheSameChecksRanAgain(t *testing.T) {
	const app = "https://app.example.com"
	for name, c := range map[string]struct {
		config map[string]any
		want   int
	}{
		"the same settings": {nil, 1},
		"a severity filter": {map[string]any{"severity": []string{"high"}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := newBindingV2Rig(t)
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
			tn := r.newTenant("nuclei")
			first := r.checksCommand(tn, "", nil, nil, nil, app)
			r.sendChecks(tn, first, ctis.CoverageFull, map[string]string{"a": app}, map[string]string{"high-template": "a"})
			if _, err := r.db.ExecContext(t.Context(), `UPDATE findings SET severity = 'critical' WHERE tenant_id = $1`, tn.tenant.String()); err != nil {
				t.Fatal(err)
			}
			next := r.checksCommand(tn, "", c.config, nil, nil, app)
			r.sendChecks(tn, next, ctis.CoverageFull, nil, nil)
			r.svc.EvaluateCommandCoverage(context.Background(), tn.tenant, next)
			var n int
			if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_closure_proposals WHERE tenant_id = $1`, tn.tenant.String()).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != c.want {
				t.Fatalf("%d closure proposals, want %d", n, c.want)
			}
		})
	}
}

// Repository findings follow the same rule: the same profile (here none) is
// not enough when the settings of the scan were narrowed in between. The
// finding stays open on the branch too.
func TestRepoAutoResolve_ClosesOnlyWhenTheSameChecksRanAgain(t *testing.T) {
	for name, c := range map[string]struct {
		config string
		closes bool
	}{
		"the same settings":   {`{}`, true},
		"another pace":        {`{"jobs": 2}`, true},
		"narrower settings":   {`{"severity": ["ERROR"]}`, false},
		"unreadable settings": {`[]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			rr := newRepoRun(t)
			rr.baseline("")
			cmd := rr.r.runCommand(rr.tn, "semgrep", "", "completed", 0)
			if _, err := rr.r.db.ExecContext(t.Context(), `UPDATE commands SET payload = payload || jsonb_build_object('config', $2::jsonb) WHERE id = $1`, cmd.String(), c.config); err != nil {
				t.Fatal(err)
			}
			rr.send(cmd, "a")
			rr.r.svc.EvaluateCommandCoverage(context.Background(), rr.tn.tenant, cmd)
			if got := rr.goneStatus(); (got == "resolved") != c.closes {
				t.Fatalf("status %s, want closed = %v", got, c.closes)
			}
			var open int
			if err := rr.r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_branch_occurrences o JOIN findings f ON f.id = o.finding_id
				WHERE f.tenant_id = $1 AND f.rule_id = 'gone' AND o.status = 'open'`, rr.tn.tenant.String()).Scan(&open); err != nil {
				t.Fatal(err)
			}
			if (open == 0) != c.closes {
				t.Fatalf("%d open occurrences on the branch, want closed = %v", open, c.closes)
			}
		})
	}
}

// An internal address in another scan zone is another machine: a run there
// closes nothing. For a public address the zone does not matter.
func TestCoverage_AnInternalAddressClosesOnlyFromTheSameZone(t *testing.T) {
	const (
		internal = "http://10.20.0.5"
		public   = "http://93.184.215.14"
		name     = "https://app.example.com"
	)
	for _, c := range []struct {
		name        string
		target      string
		first, next string // zone names, "" = none
		addrs       string // of the asset, a JSON list
		otherSensor bool
		between     string
		closes      bool
	}{
		{name: "the same zone", target: internal, first: "a", next: "a", closes: true},
		{name: "the same zone, another sensor", target: internal, first: "a", next: "a", otherSensor: true, closes: true},
		{name: "no zone on either side", target: internal, closes: true},
		{name: "another zone", target: internal, first: "a", next: "b"},
		{name: "the first zone of the organization", target: internal, next: "a"},
		{name: "no zone any more", target: internal, first: "a"},
		{name: "a renamed zone", target: internal, first: "a", next: "a", between: `UPDATE scan_zones SET name = 'renamed' WHERE tenant_id = $1 AND name = 'a'`, closes: true},
		{name: "a deleted zone", target: internal, first: "a", next: "b", between: `DELETE FROM scan_zones WHERE tenant_id = $1 AND name = 'a'`},
		{name: "a public address, another zone", target: public, first: "a", next: "b", closes: true},
		{name: "a public address, the first zone", target: public, next: "a", closes: true},
		{name: "a name at an internal address", target: name, first: "a", next: "b", addrs: `["10.20.0.5"]`},
		{name: "a name at a public and an internal address", target: name, first: "a", next: "b", addrs: `["93.184.215.14", "10.20.0.5"]`},
		{name: "a name at a public address", target: name, first: "a", next: "b", addrs: `["93.184.215.14"]`, closes: true},
		{name: "a name without a known address", target: name, first: "a", next: "b"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			r, _ := newBindingV2Rig(t)
			r.svc.SetCoverageAutoResolve(ingest.CoverageAutoResolveEnforce, ingest.DefaultBlindingGuard())
			tn := r.newTenant("nuclei")
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := r.db.ExecContext(t.Context(), q, args...); err != nil {
					t.Fatal(err)
				}
			}
			for i, z := range []string{"a", "b"} {
				exec(`INSERT INTO scan_zones (id, tenant_id, name, ranges) VALUES ($1, $2, $3, ARRAY[$4::cidr])`,
					shared.NewID().String(), tn.tenant.String(), z, []string{"10.20.0.0/24", "10.30.0.0/24"}[i])
			}
			in := func(cmd shared.ID, zone string) shared.ID {
				exec(`UPDATE commands SET scan_zone_id = (SELECT id FROM scan_zones WHERE tenant_id = $2 AND name = $3) WHERE id = $1`,
					cmd.String(), tn.tenant.String(), zone)
				return cmd
			}
			r.sendChecks(tn, in(r.checksCommand(tn, "", nil, nil, nil, c.target), c.first), ctis.CoverageFull,
				map[string]string{"a": c.target}, map[string]string{"high-template": "a"})
			if c.addrs != "" {
				exec(`UPDATE assets SET properties = COALESCE(properties, '{}') || jsonb_build_object('ip_addresses', $2::jsonb) WHERE tenant_id = $1`,
					tn.tenant.String(), c.addrs)
			}
			next := in(r.checksCommand(tn, "", nil, nil, nil, c.target), c.next)
			if c.between != "" {
				exec(c.between, tn.tenant.String())
			}
			if c.otherSensor {
				id := shared.NewID()
				exec(`INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, type, reported_tools, reported_tool_names, reported_at)
					SELECT $2, tenant_id, 'second', $3, 'rda_test', status, type, reported_tools, reported_tool_names, reported_at
					FROM sensors WHERE id = $1`, tn.sensor.String(), id.String(), "h-second-"+id.String())
				tn.sensor = id
				exec(`UPDATE commands SET sensor_id = $2 WHERE id = $1`, next.String(), tn.sensor.String())
			}
			r.sendChecks(tn, next, ctis.CoverageFull, nil, nil)
			r.svc.EvaluateCommandCoverage(ctx, tn.tenant, next)
			if status, _ := r.checksStatus(tn, "high-template"); (status == "resolved") != c.closes {
				t.Fatalf("status %s, want closed = %v", status, c.closes)
			}
			var notes int
			if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND source = 'place_not_covered'`, tn.tenant.String()).Scan(&notes); err != nil {
				t.Fatal(err)
			}
			if (notes == 1) == c.closes {
				t.Errorf("%d timeline entries, want closed = %v", notes, c.closes)
			}
		})
	}
}
