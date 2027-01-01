package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// retestable is a finding on asset that a check can look at again: a scanner
// found it with a template, the asset is in the scope, and a sensor that
// repeats the check is online.
func (r *mcpPermRig) retestable(asset string) string {
	r.t.Helper()
	tid := r.tenantA.String()
	if r.one(`SELECT count(*)::text FROM sensors WHERE tenant_id = $1 AND name = 'retest-sensor'`, tid) == "0" {
		r.t.Cleanup(func() {
			for _, table := range []string{"finding_retests", "scan_run_logs", "commands", "scan_runs"} {
				r.exec(`DELETE FROM `+table+` WHERE tenant_id = $1`, tid)
			}
		})
		id := r.uid()
		r.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, last_seen_at, api_key_hash, api_key_prefix, capabilities, reported_tools, reported_tool_names, reported_at)
			VALUES ($1, $2, 'retest-sensor', 'worker', 'active', 'online', 'daemon', now(), $3, 'octs_rt', ARRAY['retest:nuclei', 'validate:nuclei', 'validate'],
				'[{"name":"nuclei","installed":true}]', ARRAY['nuclei'], now())`,
			id, tid, "hash-"+id)
		r.exec(`INSERT INTO scope_targets (id, tenant_id, target_type, pattern, status) VALUES ($1, $2, 'domain', '*.example.com', 'active')`, r.uid(), tid)
	}
	finding := r.seedFinding(r.tenantA, asset)
	r.exec(`UPDATE findings SET source = 'dast', tool_name = 'nuclei', rule_id = 'exposed-panel' WHERE id = $1`, finding)
	return finding
}

// membersVerify gives the member role findings:verify for this test: the
// built-in role does not have it, and a check needs it.
func (r *mcpPermRig) membersVerify() {
	r.t.Helper()
	roles := permission.SystemRoles()
	member := roles[slices.IndexFunc(roles, func(s permission.SystemRole) bool { return s.Slug == "member" })].ID
	r.t.Cleanup(func() {
		r.exec(`DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = 'findings:verify'`, member)
	})
	r.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, 'findings:verify')`, member)
}

func (r *mcpPermRig) retestsOf(finding string) string {
	r.t.Helper()
	return r.one(`SELECT count(*)::text FROM finding_retests WHERE finding_id = $1`, finding)
}

type retestAnswer struct {
	State   string `json:"state"`
	Say     string `json:"say"`
	Started []struct {
		FindingID string `json:"finding_id"`
		RetestID  string `json:"retest_id"`
	} `json:"started"`
	NotStarted []struct {
		FindingID string `json:"finding_id"`
		RetestID  string `json:"retest_id"`
		Code      string `json:"code"`
	} `json:"not_started"`
}

func (r *mcpPermRig) askRetest(p mcpPerson, ids ...string) (a retestAnswer, text string) {
	r.t.Helper()
	text = r.act(p, "request_retest", map[string]any{"finding_ids": ids})
	_ = json.Unmarshal([]byte(text), &a)
	return a, text
}

// A check asked for through an application is the one of the console, in the
// person's name. Asking again starts no second one and names the first, and
// asking changes no status.
func TestMCP_RequestRetestEqualsTheConsole(t *testing.T) {
	r := newMCPRequestRig(t)
	r.membersVerify()
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	web, app := r.retestable(r.assetIn), r.retestable(r.assetIn)
	if code, body := r.call(p.web, http.MethodPost, "/api/v1/findings/"+web+"/retests", map[string]any{}); code != http.StatusAccepted && code != http.StatusCreated {
		t.Fatalf("the console: %d %.400s", code, body)
	}
	a, text := r.askRetest(p, app)
	if a.State != "done" || !strings.Contains(a.Say, "can close a finding as fixed") || len(a.Started) != 1 || a.Started[0].FindingID != app {
		t.Fatalf("%.600s", text)
	}
	const row = `SELECT concat_ws('|', trigger, requested_by, method, template_id, status) FROM finding_retests WHERE finding_id = $1`
	if byApp, byHand := r.one(row, app), r.one(row, web); byApp != byHand || !strings.Contains(byApp, p.id.String()) {
		t.Errorf("by the application %s, by hand %s", byApp, byHand)
	}
	if first := r.one(`SELECT id::text FROM finding_retests WHERE finding_id = $1`, app); first != a.Started[0].RetestID {
		t.Errorf("answers retest %s, stored %s", a.Started[0].RetestID, first)
	}
	again, text := r.askRetest(p, app)
	if again.State != "nothing_changed" || len(again.NotStarted) != 1 || again.NotStarted[0].Code != "running" ||
		again.NotStarted[0].RetestID != a.Started[0].RetestID || r.retestsOf(app) != "1" {
		t.Errorf("asked again: %.600s", text)
	}
	if r.statusOf(app) != "confirmed" {
		t.Errorf("asking moved the finding to %s", r.statusOf(app))
	}
	if n := r.one(`SELECT count(*)::text FROM finding_activities WHERE finding_id = $1 AND via_id IS NOT NULL`, app); n == "0" {
		t.Error("the history does not name the application")
	}
}

// One out of sight or of another organization answers like one that does not
// exist and starts nothing for the others in the call; a target the
// organization took out of its scope is not probed; settled a moment ago is
// too soon; a call that carries a status closes nothing.
func TestMCP_RequestRetestStaysInItsLimits(t *testing.T) {
	r := newMCPRequestRig(t)
	// The built-in member role does not have the right.
	unverified := r.retestable(r.assetIn)
	if _, text := r.askRetest(r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite), unverified); r.retestsOf(unverified) != "0" {
		t.Errorf("without findings:verify: %.500s", text)
	}
	r.membersVerify()
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	mine, absent := r.retestable(r.assetIn), r.uid()
	_, missing := r.askRetest(p, mine, absent)
	for name, id := range map[string]string{"out of sight": r.findingOut, "another organization": r.findingB} {
		if _, text := r.askRetest(p, mine, id); strings.ReplaceAll(text, id, absent) != missing || !strings.Contains(text, "not_found") {
			t.Errorf("%s: %.500s", name, text)
		}
		if r.retestsOf(id) != "0" || r.retestsOf(mine) != "0" {
			t.Errorf("%s: a check was started", name)
		}
	}
	r.act(p, "request_retest", map[string]any{"finding_ids": []string{mine}, "status": "resolved", "target": "https://victim.example.net"})
	if r.retestsOf(mine) != "0" || r.statusOf(mine) != "confirmed" {
		t.Error("a call with a status and a target did something")
	}

	excluded := r.seedAsset(r.tenantA)
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, p.id.String(), r.tenantA.String(), excluded)
	r.exec(`INSERT INTO scope_exclusions (id, tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at) SELECT gen_random_uuid(), tenant_id, 'domain', name, 'not ours to test', 'active', 'approver', now() FROM assets WHERE id = $1`, excluded)
	out := r.retestable(excluded)
	a, text := r.askRetest(p, mine, out)
	if a.State != "partly_done" || len(a.Started) != 1 || a.Started[0].FindingID != mine || len(a.NotStarted) != 1 || a.NotStarted[0].Code != "out_of_scope" || r.retestsOf(out) != "0" {
		t.Errorf("an excluded target: %.600s", text)
	}

	r.exec(`UPDATE finding_retests SET status = 'completed', outcome = 'still_vulnerable', completed_at = now() WHERE finding_id = $1`, mine)
	if a, text := r.askRetest(p, mine); len(a.NotStarted) != 1 || a.NotStarted[0].Code != "too_soon" || r.retestsOf(mine) != "1" {
		t.Errorf("asked a moment ago: %.600s", text)
	}
}
