package server

// Every tool of the registry, called over HTTP with real connections: the
// owner of an organization, a member of it who reads one asset, a connection
// that reads only its person's own data, and no connection. No answer carries
// data the person behind the connection may not read. A new tool fails this
// test until it has a line in mcpReachLines.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jwt"
)

// mcpReachLines says, for every tool, which ids it is asked about. The empty
// call and the searches are made for each tool as well.
var mcpReachLines = map[string][]string{
	"about_connection":         {},
	"add_finding_comment":      {"finding_id"},
	"campaign_report_stats":    {"campaign_id"},
	"change_with":              {},
	"check_scope":              {},
	"compliance_posture":       {},
	"describe_agent":           {},
	"draft_pentest_finding":    {"campaign_id", "asset_id"},
	"explain_finding_priority": {"finding_id"},
	"finding_stats":            {},
	"find_tools":               {},
	"get_ai_answer":            {"finding_id"},
	"get_asset":                {"asset_id"},
	"get_campaign":             {"campaign_id"},
	"get_exposure_chains":      {},
	"get_finding":              {"finding_id"},
	"get_guide":                {},
	"get_pentest_finding":      {"finding_id"},
	"get_program_figures":      {},
	"get_status":               {"finding_id"},
	"get_task":                 {"task_id"},
	"get_threat":               {"threat_id"},
	"get_vulnerability":        {},
	"list_active_cves":         {},
	"list_ai_questions":        {},
	"list_assets":              {},
	"list_campaign_findings":   {"campaign_id"},
	"list_campaigns":           {},
	"list_findings":            {"asset_id"},
	"list_finding_templates":   {},
	"list_finding_transitions": {"finding_id"},
	"list_indicators":          {},
	"list_leaked_accounts":     {},
	"list_remediation_groups":  {},
	"list_retests":             {"finding_id", "campaign_id"},
	"list_saved_views":         {},
	"list_tasks":               {"finding_id"},
	"list_threat_actors":       {},
	"list_threats":             {"asset_id"},
	"list_vulnerabilities":     {},
	"mark_duplicate":           {"finding_id"},
	"my_work":                  {},
	"propose_finding_status":   {"finding_id"},
	"read_with":                {},
	"report_fix":               {"finding_id"},
	"save_tasks":               {},
	"request_retest":           {"finding_id"},
	"request_severity":         {"finding_id"},
	"search_assets":            {},
	"search_knowledge":         {},
	"undo_change":              {"change_id"},
	"update_findings":          {"finding_id"},
	"withdraw_request":         {"finding_id"},
}

type mcpReachRig struct {
	*mcpPermRig
	limits *redis.Client
}

// forgetCodeAttempts empties the budget of entered codes, which is kept per
// address and shared by every test of the run.
func (r *mcpReachRig) forgetCodeAttempts() {
	r.t.Helper()
	keys, err := r.limits.Client().Keys(context.Background(), "*mcp-user-code*").Result()
	if err != nil {
		r.t.Fatal(err)
	}
	if len(keys) > 0 {
		if err := r.limits.Client().Del(context.Background(), keys...).Err(); err != nil {
			r.t.Fatal(err)
		}
	}
}

// form posts an OAuth form, as a terminal does.
func (r *mcpReachRig) form(path string, values url.Values) map[string]any {
	r.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, r.srv.URL+path, strings.NewReader(values.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || resp.StatusCode != http.StatusOK {
		r.t.Fatalf("%s: %d %s", path, resp.StatusCode, raw)
	}
	return out
}

// deviceConnection signs a terminal in with a device code, approved by the
// person of the session, and returns its access token.
func (r *mcpReachRig) deviceConnection(session string) string {
	r.t.Helper()
	r.forgetCodeAttempts()
	codes := r.form("/oauth/device_authorization", url.Values{"client_id": {mcpoauth.DeviceClientID}, "scope": {"mcp:read mcp:write"}})
	status, body := r.call(session, http.MethodPost, "/api/v1/oauth/device/", map[string]any{"user_code": codes["user_code"]})
	var entered struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(body), &entered); err != nil || status != http.StatusOK {
		r.t.Fatalf("enter the code: %d %s", status, body)
	}
	if status, body = r.call(session, http.MethodGet, "/api/v1/oauth/requests/"+entered.RequestID, nil); status != http.StatusOK {
		r.t.Fatalf("consent page: %d %s", status, body)
	}
	status, body = r.call(session, http.MethodPost, "/api/v1/oauth/requests/"+entered.RequestID+"/approve",
		map[string]any{"wide_read": true, "finding_details": true})
	if status != http.StatusOK {
		r.t.Fatalf("approve: %d %s", status, body)
	}
	tok := r.form("/oauth/token", url.Values{"grant_type": {mcpoauth.DeviceGrantType}, "device_code": {codes["device_code"].(string)},
		"client_id": {mcpoauth.DeviceClientID}})
	return tok["access_token"].(string)
}

// newMCPReachRig wires the step-up gate, as the server does when it starts.
func newMCPReachRig(t *testing.T) *mcpReachRig {
	t.Helper()
	r := &mcpReachRig{mcpPermRig: newMCPPermRig(t)}
	wireStepUpGate(&r.handlers, r.services, r.handlers.StepUpPolicies)
	rc, err := redis.New(&r.cfg.Redis, initLogger(r.cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rc.Close() })
	r.limits = rc
	return r
}

// requireStepUp starts a device sign-in and approves it with a session whose
// sign-in is old: the step-up gate refuses it.
func (r *mcpReachRig) requireStepUp(token, session string) {
	r.t.Helper()
	r.forgetCodeAttempts()
	codes := r.form("/oauth/device_authorization", url.Values{"client_id": {mcpoauth.DeviceClientID}, "scope": {"mcp:read mcp:write"}})
	status, body := r.call(token, http.MethodPost, "/api/v1/oauth/device/", map[string]any{"user_code": codes["user_code"]})
	var entered struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(body), &entered); err != nil || status != http.StatusOK {
		r.t.Fatalf("enter the code: %d %s", status, body)
	}
	r.exec(`UPDATE sessions SET step_up_at = NULL, step_up_spent_at = NULL, created_at = now() - interval '2 hours' WHERE id = $1`, session)
	// Not r.call: that renews the proof of identity first.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, r.srv.URL+"/api/v1/oauth/requests/"+entered.RequestID+"/approve",
		strings.NewReader(`{"finding_details":true}`))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "STEP_UP_REQUIRED") {
		r.t.Errorf("approval without a fresh proof of identity: %d %s", resp.StatusCode, raw)
	}
}

// allowDetails turns on the organization setting for details of findings.
func (r *mcpReachRig) allowDetails() {
	r.t.Helper()
	r.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{mcp}', jsonb_build_object('finding_details', jsonb_build_object('at', now() - interval '1 minute', 'by', 'owner'))) WHERE id = $1`, r.tenantA.String())
}

func (r *mcpReachRig) ask(token, tool string, args map[string]any) (int, string) {
	r.t.Helper()
	return r.call(token, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
}

func TestMCP_EveryToolReadsWhatItsPersonReads(t *testing.T) {
	t.Setenv("APP_URL", "https://console.example.com")
	t.Setenv("RATE_LIMIT_ENABLED", "false")
	r := newMCPReachRig(t)
	r.handlers.MCP.ListEveryTool()

	registry := r.handlers.MCP.ToolNames()
	for _, name := range registry {
		if _, ok := mcpReachLines[name]; !ok {
			t.Errorf("%s has no line in mcpReachLines: say which ids it is asked about", name)
		}
	}
	for name := range mcpReachLines {
		if !slices.Contains(registry, name) {
			t.Errorf("mcpReachLines names %s, which is not a tool", name)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	// The member holds every permission of the member role, without all data.
	role := r.uid()
	r.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level, has_full_data_access) VALUES ($1::uuid, $2, 'r-'||$1::text, 'wide permissions', 10, false)`, role, r.tenantA.String())
	r.exec(`INSERT INTO role_permissions (role_id, permission_id) SELECT $1, permission_id FROM role_permissions WHERE role_id = $2`, role, "00000000-0000-0000-0000-000000000003")
	r.exec(`DELETE FROM user_roles WHERE user_id = $1`, r.member.String())
	r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, r.member.String(), r.tenantA.String(), role)
	r.useAI(r.tenantA, r.userA, aiaccessdom.Use, r.userA, r.member)
	memberSession, err := r.gen.GenerateTenantScopedAccessToken(r.member.String(), r.member.String()+"@xo.test", "m", r.seedSession(r.member),
		jwt.TenantMembership{TenantID: r.tenantA.String(), TenantSlug: r.slugA, Role: "member"}, false, 0, "password")
	if err != nil {
		t.Fatal(err)
	}

	// Details of findings are on, so the walk covers them too.
	r.allowDetails()
	for _, id := range []string{r.findingOut, r.findingB} {
		r.exec(`UPDATE findings SET description = 'reach-description-' || $1 WHERE id = $1::uuid`, id)
	}

	// An asset of a private program the member is not in.
	prog, private := r.uid(), r.uid()
	r.exec(`INSERT INTO bounty_programs (id, tenant_id, name, program_url, terms_sha256, visibility) VALUES ($1, $2, 'reach-program', 'https://program.example.com', repeat('0', 64), 'private')`, prog, r.tenantA.String())
	r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, program_only) VALUES ($1, $2, 'private-reach.example.com', 'domain', 'public', 'critical', true)`, private, r.tenantA.String())
	r.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`, r.tenantA.String(), private, prog)
	privateFinding := r.seedFinding(r.tenantA, private)

	text := func(table, col, id string) string {
		var s string
		if err := r.db.QueryRowContext(t.Context(), `SELECT `+col+` FROM `+table+` WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	assetB := text("findings", "asset_id", r.findingB)
	foreign := []string{r.findingB, assetB, text("assets", "name", assetB), text("findings", "message", r.findingB), "reach-description-" + r.findingB}
	beyondMember := []string{r.assetOut, r.findingOut, text("assets", "name", r.assetOut), text("findings", "message", r.findingOut),
		private, "private-reach.example.com", privateFinding, "reach-description-" + r.findingOut}
	// The member's own asset: a narrow connection of the owner reads none of it.
	all := slices.Concat(beyondMember, []string{r.assetIn, r.findingIn, text("assets", "name", r.assetIn), text("findings", "message", r.findingIn)})

	ids := map[string][]string{
		"finding_id":  {r.findingIn, r.findingOut, r.findingB, privateFinding, r.pentest},
		"asset_id":    {r.assetIn, r.assetOut, assetB, private},
		"campaign_id": {r.campaign},
		"task_id":     {r.seedTaskFor(r.findingOut, r.userA.String(), "reach task")},
		"threat_id":   {r.seedThreat(r.tenantA, r.cve, r.assetOut)},
	}

	// Changes another connection made, in both organizations: nobody here may
	// take them back.
	change := func(tenant shared.ID, user, finding string) string {
		id := r.uid()
		r.exec(`INSERT INTO mcp_ai_changes (id, tenant_id, user_id, grant_id, run_id, call_id, finding_id, old_status, new_status)
			SELECT $1, $2, $3, $4, $5, $6, id, 'new', status FROM findings WHERE tenant_id = $2 AND id = $7`,
			id, tenant.String(), user, r.uid(), r.uid(), r.uid(), finding)
		return id
	}
	ids["change_id"] = []string{change(r.tenantA, r.userA.String(), r.findingOut), change(r.tenantB, r.userB.String(), r.findingB), r.uid()}

	// walk calls every tool and refuses any answer that carries a hidden value.
	// A connection that spent its request budget is made again (a new grant).
	walk := func(who string, connect func() string, hidden []string) string {
		t.Helper()
		token := connect()
		for _, name := range registry {
			calls := []map[string]any{{}, {"cve": r.cve}, {"query": "reach"}, {"search": "xo"}, {"target": "private-reach.example.com"},
				{"tool": "search_assets", "arguments": map[string]any{}}}
			for _, arg := range mcpReachLines[name] {
				for _, id := range ids[arg] {
					one := map[string]any{arg: id, "comment": "reach comment", "status": "in_progress", "justification": "reach note"}
					if name == "get_status" {
						one = map[string]any{"kind": "finding", "id": id}
					}
					if name == "update_findings" || name == "request_retest" {
						one["finding_ids"] = []string{id}
					}
					if name == "mark_duplicate" {
						one["pairs"] = []map[string]any{{"finding_id": id, "duplicate_of": id}}
					}
					if name == "request_severity" {
						one = map[string]any{arg: id, "severity": "critical", "reason": "reach note"}
					}
					if name == "undo_change" {
						one = map[string]any{"change_ids": []string{id}}
					}
					calls = append(calls, one)
				}
			}
			for _, args := range calls {
				status, out := r.ask(token, name, args)
				if status == http.StatusTooManyRequests {
					token = connect()
					status, out = r.ask(token, name, args)
				}
				if status != http.StatusOK {
					t.Fatalf("%s, %s %v: status %d %.300s", who, name, args, status, out)
				}
				asked, _ := json.Marshal(args)
				for _, v := range hidden {
					// An answer may repeat an id it was asked about, in a refusal.
					if strings.Contains(out, v) && (!strings.Contains(string(asked), v) || !strings.Contains(out, "error")) {
						t.Errorf("%s, %s %v: answers %q", who, name, args, v)
					}
				}
			}
		}
		return connect()
	}

	connectOwner := func() string { return r.deviceConnection(r.tokenA) }
	memberToken := walk("member", func() string { return r.deviceConnection(memberSession.AccessToken) }, slices.Concat(foreign, beyondMember))
	ownerToken := walk("owner", connectOwner, foreign)

	// The owner's connection reads everything the owner reads, with every tool
	// that names a finding or an asset; the member's does not.
	for name, c := range map[string]struct {
		args map[string]any
		want string
		// echoes: a refusal repeats the id asked about.
		echoes bool
	}{
		"list_findings":            {args: map[string]any{"limit": 100}, want: r.findingOut},
		"search_assets":            {args: map[string]any{}, want: r.assetOut},
		"get_finding":              {args: map[string]any{"finding_id": r.findingOut}, want: r.findingOut, echoes: true},
		"get_asset":                {args: map[string]any{"asset_id": r.assetOut}, want: r.assetOut, echoes: true},
		"explain_finding_priority": {args: map[string]any{"finding_id": r.findingOut}, want: r.findingOut, echoes: true},
	} {
		if _, out := r.ask(ownerToken, name, c.args); !strings.Contains(out, c.want) || strings.Contains(out, `"isError":true`) {
			t.Errorf("owner, %s: does not read what the owner reads: %.600s", name, out)
		}
		if _, out := r.ask(memberToken, name, c.args); !c.echoes && strings.Contains(out, c.want) {
			t.Errorf("member, %s: reads beyond their reach: %.600s", name, out)
		}
	}
	for _, id := range []string{r.findingOut, privateFinding} {
		if _, out := r.ask(ownerToken, "list_finding_transitions", map[string]any{"finding_id": id}); strings.Contains(out, `"isError":true`) || strings.Contains(out, `"error":{`) {
			t.Errorf("owner, list_finding_transitions: %.400s", out)
		}
	}
	if _, out := r.ask(ownerToken, "search_assets", map[string]any{}); !strings.Contains(out, private) {
		t.Errorf("owner does not read the private program asset: %.600s", out)
	}

	// The same connection, made narrow as one approved before: it reads only
	// what is given to the owner directly (nothing here), and says so.
	ownerToken = walk("narrow connection", func() string {
		token := connectOwner()
		r.exec(`UPDATE mcp_oauth_grants SET reach_follows_person = false, full_data = false WHERE tenant_id = $1 AND user_id = $2`,
			r.tenantA.String(), r.userA.String())
		return token
	}, slices.Concat(foreign, all))
	for _, name := range []string{"about_connection", "list_findings", "search_assets", "finding_stats", "my_work"} {
		if _, out := r.ask(ownerToken, name, map[string]any{}); !strings.Contains(out, "connected-apps") {
			t.Errorf("narrow connection, %s: does not say how to read everything: %.600s", name, out)
		}
	}
	// The same words for a hidden id and for one that does not exist.
	_, hidden := r.ask(ownerToken, "get_finding", map[string]any{"finding_id": r.findingOut})
	_, absent := r.ask(ownerToken, "get_finding", map[string]any{"finding_id": shared.NewID().String()})
	if xoNormalize(hidden) != xoNormalize(absent) {
		t.Errorf("hidden and absent answers differ:\n%.600s\n%.600s", hidden, absent)
	}

	// No connection: nothing is answered.
	r.exec(`UPDATE mcp_oauth_grants SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2`, r.tenantA.String(), r.userA.String())
	for _, token := range []string{ownerToken, "not-a-token"} {
		for _, name := range registry {
			if status, out := r.ask(token, name, map[string]any{}); status != http.StatusUnauthorized {
				t.Errorf("no connection, %s: status %d %.200s", name, status, out)
			}
		}
	}

	var undone int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM mcp_ai_changes
		WHERE tenant_id IN ($1, $2) AND undone_at IS NOT NULL`, r.tenantA.String(), r.tenantB.String()).Scan(&undone); err != nil || undone != 0 {
		t.Errorf("%d changes of another connection were taken back (%v)", undone, err)
	}

	// Nothing was written to the other organization.
	var comments int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_comments WHERE finding_id = $1`, r.findingB).Scan(&comments); err != nil || comments != 0 {
		t.Errorf("%d comments on the other organization's finding (%v)", comments, err)
	}
}

// The organization's owner, who holds no scope row, signs a terminal in with a
// device code: every asset and finding the owner sees on the web is read, and
// the details of a finding once the organization allows them.
func TestMCP_OwnerDeviceSignInReadsEverything(t *testing.T) {
	t.Setenv("APP_URL", "https://console.example.com")
	t.Setenv("RATE_LIMIT_ENABLED", "false")
	r := newMCPReachRig(t)
	r.useAI(r.tenantA, r.userA, aiaccessdom.Use, r.userA)
	r.allowDetails()
	r.exec(`UPDATE findings SET description = 'reach-description' WHERE id = $1`, r.findingOut)
	var rows int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM user_accessible_assets WHERE user_id = $1`, r.userA.String()).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("the owner must hold no scope row: %d (%v)", rows, err)
	}

	// Without a fresh proof of identity the approval is refused.
	r.requireStepUp(r.tokenA, r.sessionA)
	token := r.deviceConnection(r.tokenA)
	for _, c := range []struct {
		tool string
		args map[string]any
		want []string
	}{
		{"list_findings", map[string]any{"limit": 100}, []string{r.findingIn, r.findingOut}},
		{"search_assets", map[string]any{}, []string{r.assetIn, r.assetOut}},
		{"get_finding", map[string]any{"finding_id": r.findingOut, "include": []string{"description"}}, []string{"reach-description"}},
	} {
		_, out := r.ask(token, c.tool, c.args)
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in %.900s", c.tool, want, out)
			}
		}
	}
}

// Widening a connection is its person's own act in the console: no token or
// key, and nobody else, can do it.
func TestMCP_ReadAsMeIsOnlyTheirOwn(t *testing.T) {
	t.Setenv("APP_URL", "https://console.example.com")
	t.Setenv("RATE_LIMIT_ENABLED", "false")
	r := newMCPReachRig(t)
	r.useAI(r.tenantA, r.userA, aiaccessdom.Use, r.userA)
	r.allowDetails()
	mcpToken := r.deviceConnection(r.tokenA)
	var grant string
	if err := r.db.QueryRowContext(t.Context(), `SELECT id FROM mcp_oauth_grants WHERE user_id = $1 AND revoked_at IS NULL`, r.userA.String()).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	r.exec(`UPDATE mcp_oauth_grants SET reach_follows_person = false, full_data = false WHERE id = $1`, grant)
	follows := func() bool {
		var v bool
		if err := r.db.QueryRowContext(t.Context(), `SELECT reach_follows_person FROM mcp_oauth_grants WHERE id = $1`, grant).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	key, err := r.services.APIKey.Create(t.Context(), apikey.CreateInput{TenantID: r.tenantA.String(), UserID: r.userA.String(),
		CreatedBy: r.userA.String(), Name: xoName("key"), ExpiresInDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	memberSession, err := r.gen.GenerateTenantScopedAccessToken(r.member.String(), r.member.String()+"@xo.test", "m", r.seedSession(r.member),
		jwt.TenantMembership{TenantID: r.tenantA.String(), TenantSlug: r.slugA, Role: "member"}, false, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mcp-access/my-connections/" + grant + "/person-reach"
	for _, c := range []struct {
		who, token string
		want       []int
	}{
		{"an MCP token", mcpToken, []int{http.StatusUnauthorized, http.StatusForbidden}},
		{"an API key", key.Plaintext, []int{http.StatusUnauthorized, http.StatusForbidden}},
		{"another person", memberSession.AccessToken, []int{http.StatusNotFound}},
		{"another organization", r.tokenB, []int{http.StatusNotFound}},
	} {
		status, body := r.call(c.token, http.MethodPost, path, nil)
		if !slices.Contains(c.want, status) {
			t.Errorf("%s: %d %.300s", c.who, status, body)
		}
		if follows() {
			t.Fatalf("%s widened the connection", c.who)
		}
	}
	if status, body := r.call(r.tokenA, http.MethodPost, path, nil); status != http.StatusNoContent || !follows() {
		t.Fatalf("its own person: %d %.300s", status, body)
	}
}
