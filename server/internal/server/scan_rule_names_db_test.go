package server

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The value of a name condition of a scan's rule is a target name in another
// place (docs/architecture/scan-run-names.md): every answer that carries the
// rule follows the reader's data scope, over the real wiring.

const ruleMine, ruleOther = "a.sel.example.com", "hidden.sel.example.com"

// nameRule matches both assets: one by its tag, the other by name.
func nameRule(name string) json.RawMessage {
	return json.RawMessage(`{"v":1,"filter":{"any":[{"field":"tag","op":"in","value":["env:sel"]},{"not":{"not":{"field":"name","op":"in","value":["` + name + `"]}}}]}}`)
}

// compact drops the spaces of an indented export.
func compact(body string) string { return strings.ReplaceAll(body, `": `, `":`) }

func (h *selStack) ruleAssets() shared.ID {
	a := h.asset(h.tenantA, ruleMine, "env:sel")
	h.asset(h.tenantA, ruleOther)
	return a
}

func (h *selStack) onlineSensor() {
	h.t.Helper()
	sensor := shared.NewID().String()
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix,
		last_seen_at, heartbeat_interval_seconds, heartbeat_due_at, reported_tools, reported_tool_names, reported_at, trust_level)
		VALUES ($1::uuid, $2, 's', 'worker', 'active', 'online', 'daemon', 'h-' || $1::text, 'octs_tst', now(), 60, now() + interval '60 seconds',
		'[{"name":"nuclei","version":"3.4.2","installed":true}]', ARRAY['nuclei'], now(), 'trusted')`, sensor, h.tenantA.String())
	h.exec(`UPDATE sensor_grants SET job_types = NULL, tools = NULL, capabilities = NULL, tier_ceiling = 2,
		target_network = 'any', target_cidrs = NULL, target_domains = NULL WHERE sensor_id = $1`, sensor)
}

// ruleNameHidden: the answer keeps the rule without the name, and says so.
func ruleNameHidden(t *testing.T, where, body string) {
	t.Helper()
	body = compact(body)
	if strings.Contains(body, ruleOther) {
		t.Errorf("%s names an asset outside the reader's data scope: %.1500s", where, body)
	}
	if !strings.Contains(body, `"value_hidden":true`) || !strings.Contains(body, "env:sel") {
		t.Errorf("%s does not keep the rest of the rule and say that a name is left out: %.1500s", where, body)
	}
}

func ruleNameShown(t *testing.T, where, body string) {
	t.Helper()
	if !strings.Contains(body, ruleOther) || strings.Contains(body, "value_hidden") {
		t.Errorf("%s limits a reader it should not: %.1500s", where, body)
	}
}

func TestScanRuleNames_ScanAndRuns_DB(t *testing.T) {
	h := newSelStack(t)
	h.onlineSensor()
	member := h.scoped(scanWriter, h.ruleAssets())
	form := scanForm("rule by name", nameRule(ruleOther))
	form["target_options"] = map[string]any{"include_unresolved": true} // the test names are not in DNS
	scan := h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans", form, http.StatusCreated))
	path := "/api/v1/scans/" + scan.ID

	var run struct {
		ID string `json:"id"`
	}
	started := h.want(member, http.MethodPost, path+"/trigger", map[string]any{}, http.StatusCreated)
	if err := json.Unmarshal([]byte(started), &run); err != nil {
		t.Fatal(err)
	}
	t.Run("answer of run now", func(t *testing.T) { ruleNameHidden(t, "run now", started) })
	for name, read := range map[string]string{
		"scan": path, "scan list": "/api/v1/scans", "export": path + "/export",
		"runs of the scan": path + "/runs", "latest run": path + "/runs/latest", "run of the scan": path + "/runs/" + run.ID,
		"run list": "/api/v1/scan-runs", "run": "/api/v1/scan-runs/" + run.ID,
	} {
		t.Run(name, func(t *testing.T) {
			body := h.want(member, http.MethodGet, read, nil, http.StatusOK)
			ruleNameHidden(t, name, body)
			if strings.Contains(name, "run") && (!strings.Contains(body, `"matched":2`) || !strings.Contains(body, `"withheld":1`)) {
				t.Errorf("the counts are gone: %.1500s", body)
			}
			ruleNameShown(t, name+" for the owner", h.want(h.owner, http.MethodGet, read, nil, http.StatusOK))
		})
	}
}

// The author sees what they typed into their own scan, and a name in the
// reader's scope is shown, as for typed targets.
func TestScanRuleNames_Exceptions_DB(t *testing.T) {
	h := newSelStack(t)
	member := h.scoped(scanWriter, h.ruleAssets())
	own := h.create(member, "own", nameRule(ruleOther))
	for _, read := range []string{"/api/v1/scans/" + own.ID, "/api/v1/scans/" + own.ID + "/export"} {
		ruleNameShown(t, "own scan "+read, h.want(member, http.MethodGet, read, nil, http.StatusOK))
	}
	seen := h.create(h.owner, "in scope", nameRule(ruleMine))
	if body := h.want(member, http.MethodGet, "/api/v1/scans/"+seen.ID, nil, http.StatusOK); !strings.Contains(body, ruleMine) || strings.Contains(body, "value_hidden") {
		t.Errorf("a name in the reader's scope is left out: %s", body)
	}
}

// Nobody saves a rule without the condition whose name was left out, and a
// copy does not hand the name to somebody who may not see it.
func TestScanRuleNames_Writing_DB(t *testing.T) {
	h := newSelStack(t)
	member := h.scoped(scanWriter, h.ruleAssets())
	scan := h.create(h.owner, "stored", nameRule(ruleOther))
	path := "/api/v1/scans/" + scan.ID
	before := string(h.scan(h.want(h.owner, http.MethodGet, path, nil, http.StatusOK)).Rule)
	masked := h.scan(h.want(member, http.MethodGet, path, nil, http.StatusOK)).Rule
	file := h.want(member, http.MethodGet, path+"/export", nil, http.StatusOK)

	for name, c := range map[string]struct {
		who          selPerson
		method, path string
		body         any
	}{
		"create":            {member, http.MethodPost, "/api/v1/scans", scanForm("copy", masked)},
		"update":            {h.owner, http.MethodPut, path, map[string]any{"asset_selection": masked}},
		"import":            {member, http.MethodPost, "/api/v1/scans/import", strings.Replace(file, `"stored"`, `"imported"`, 1)},
		"approval preview":  {member, http.MethodPost, "/api/v1/scans/approval-preview", map[string]any{"scan_type": "single", "scanner_name": "nuclei", "asset_selection": masked}},
		"selection preview": {member, http.MethodPost, "/api/v1/assets/selection/preview", map[string]any{"purpose": "scan", "selection": masked}},
	} {
		code, out := h.call(c.who.token, c.method, c.path, c.body)
		if code != http.StatusBadRequest || !strings.Contains(out, "a name was left out") {
			t.Errorf("%s with the left-out name: %d %s", name, code, out)
		}
	}
	// Other fields: only the owner, or somebody who sees everything, edits a
	// scan with a rule; the rule stays as it was.
	if code, out := h.call(member.token, http.MethodPut, path, map[string]any{"name": "renamed"}); code != http.StatusForbidden || codeOf(out) != "SELECTION_EDIT_REFUSED" {
		t.Errorf("edit by the member: %d %s", code, out)
	}
	got := h.scan(h.want(h.owner, http.MethodPut, path, map[string]any{"name": "renamed"}, http.StatusOK))
	if got.Name != "renamed" || string(got.Rule) != before || !strings.Contains(before, ruleOther) {
		t.Errorf("the stored rule changed: %s, was %s", got.Rule, before)
	}
}

// A copy belongs to whoever makes it, and the owner sees what the scan holds:
// a scan with something left out is not copied for that reader, with nothing
// written, and never without the part they cannot see.
func TestScanRuleNames_CloneRefused_DB(t *testing.T) {
	h := newSelStack(t)
	member := h.scoped(scanWriter, h.ruleAssets())
	typed := func(name string, targets ...string) selScan {
		return h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans",
			map[string]any{"name": name, "scan_type": "single", "scanner_name": "nuclei", "targets": targets}, http.StatusCreated))
	}
	count := func() (n int) {
		t.Helper()
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM scans WHERE tenant_id = $1`, h.tenantA.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	clone := func(who selPerson, id string) (int, string) {
		return h.call(who.token, http.MethodPost, "/api/v1/scans/"+id+"/clone", map[string]any{"name": "copy " + shared.NewID().String()})
	}
	for name, id := range map[string]string{
		"rule with a name":                  h.create(h.owner, "rule", nameRule(ruleOther)).ID,
		"typed target that is no asset":     typed("typed", ruleMine, "typed-only.sel.example.com").ID,
		"typed target outside the scope":    typed("outside", ruleMine, ruleOther).ID,
		"typed wildcard names no one asset": h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans", map[string]any{"name": "wild", "scan_type": "single", "scanner_name": "subfinder", "targets": []string{"*.sel.example.com"}}, http.StatusCreated)).ID,
	} {
		before := count()
		code, out := clone(member, id)
		if code != http.StatusForbidden || codeOf(out) != "SCAN_CLONE_NAMES_HIDDEN" || strings.Contains(out, "sel.example.com") {
			t.Errorf("%s: %d %s", name, code, out)
		}
		if n := count(); n != before {
			t.Errorf("%s: %d scans, want %d", name, n, before)
		}
		if code, out := clone(h.owner, id); code != http.StatusCreated {
			t.Errorf("%s, by the owner: %d %s", name, code, out)
		}
	}
	for name, id := range map[string]string{
		"rule without a name": h.create(h.owner, "tags", tagRule("env:sel")).ID,
		"names in the scope":  typed("mine", ruleMine).ID,
		"their own rule":      h.create(member, "own", nameRule(ruleOther)).ID,
	} {
		if code, out := clone(member, id); code != http.StatusCreated {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
}

// Every GET route is read as a member with a limited data scope and every read
// permission but the audit log's: none may name what the rule's name, domain
// and ip conditions hold. A route that starts to carry the rule is not in the
// list below and fails here, so it is not forgotten.
func TestScanRuleNames_EveryAnswer_DB(t *testing.T) {
	t.Setenv("RATE_LIMIT_ENABLED", "false") // one reader asks every route
	h := newSelStack(t)
	h.onlineSensor()
	mine := h.ruleAssets()
	rows, err := h.db.QueryContext(context.Background(), `SELECT id FROM permissions WHERE id LIKE '%:read' AND id NOT LIKE 'audit%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var perms []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		perms = append(perms, p)
	}
	if err := rows.Err(); err != nil || len(perms) < 20 {
		t.Fatalf("%d read permissions, %v", len(perms), err)
	}
	reader := h.scoped(perms, mine)

	// Values that stand nowhere but in the rule.
	secrets := []string{"rule-name-xq", "rule-domain-xq.example.com", "198.51.100.77"}
	form := scanForm("everywhere", json.RawMessage(`{"v":1,"filter":{"any":[{"field":"tag","op":"in","value":["env:sel"]},
		{"field":"name","op":"in","value":["*`+secrets[0]+`*"]},{"field":"domain","op":"in","value":["`+secrets[1]+`"]},{"field":"ip","op":"in","value":["`+secrets[2]+`"]}]}}`))
	form["target_options"] = map[string]any{"include_unresolved": true}
	scan := h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans", form, http.StatusCreated)).ID
	idOf := func(body string) string {
		t.Helper()
		var x struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(body), &x); err != nil || x.ID == "" {
			t.Fatalf("%v: %s", err, body)
		}
		return x.ID
	}
	run := idOf(h.want(h.owner, http.MethodPost, "/api/v1/scans/"+scan+"/trigger", map[string]any{}, http.StatusCreated))
	h.holdScans(reader.id)
	request := idOf(h.want(h.owner, http.MethodPost, "/api/v1/scans/"+scan+"/approval", map[string]any{"justification": "quarterly"}, http.StatusCreated))

	router, ok := h.srv.Config.Handler.(chi.Routes)
	if !ok {
		t.Fatalf("the router is a %T, not walkable", h.srv.Config.Handler)
	}
	carries, param := map[string]bool{}, regexp.MustCompile(`\{[^}]+\}`)
	client := &http.Client{Timeout: 5 * time.Second}
	routes, answered := 0, 0
	walk := func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet || !strings.HasPrefix(route, "/api/v1/") || strings.Contains(route, "*") || strings.Contains(route, "stream") {
			return nil
		}
		routes++
		ids := []string{scan}
		if param.MatchString(route) {
			ids = []string{scan, run, request}
		}
		for _, id := range ids {
			path := param.ReplaceAllString(strings.ReplaceAll(route, "{runId}", run), id)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, h.srv.URL+path, nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+reader.token)
			res, err := client.Do(req)
			if err != nil {
				t.Logf("%s: no answer: %v", route, err)
				continue
			}
			raw, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode == http.StatusTooManyRequests {
				t.Fatalf("%s: the walk is rate limited", route)
			}
			if res.StatusCode != http.StatusOK {
				continue
			}
			answered++
			body := compact(string(raw))
			for _, secret := range secrets {
				if strings.Contains(body, secret) {
					t.Errorf("%s names %s of the rule: %.800s", route, secret, body)
				}
			}
			if strings.Contains(body, `"value_hidden":true`) {
				carries[strings.TrimSuffix(route, "/")] = true
				if !strings.Contains(body, "env:sel") {
					t.Errorf("%s does not keep the tag condition: %.800s", route, body)
				}
			}
		}
		return nil
	}
	if err := chi.Walk(router, walk); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d GET routes, %d answers", routes, answered)
	want := []string{
		"/api/v1/scan-approvals", "/api/v1/scan-approvals/{id}", "/api/v1/scan-runs", "/api/v1/scan-runs/{id}",
		"/api/v1/scans", "/api/v1/scans/{id}", "/api/v1/scans/{id}/approval", "/api/v1/scans/{id}/export",
		"/api/v1/scans/{id}/runs", "/api/v1/scans/{id}/runs/latest", "/api/v1/scans/{id}/runs/{runId}",
	}
	if got := slices.Sorted(maps.Keys(carries)); !slices.Equal(got, want) {
		t.Errorf("answers that carry the rule:\n%s\nwant\n%s\nA new one must go through ReaderNames and be added here.", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// holdScans makes every scan need the approval of approver.
func (h *selStack) holdScans(approver shared.ID) {
	h.t.Helper()
	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}', ('{"mode":"on","rules":[{"id":"6b1f5d1e-6a8e-4f53-9d5a-1f3e1b2c3d4e",
		"name":"All scans","enabled":true,"conditions":{"min_intensity":"active"},"requirement":{"approvals":1,"approver_user_ids":["' || $2::text || '"]}}]}')::jsonb) WHERE id = $1`,
		h.tenantA.String(), approver.String())
}

func TestScanRuleNames_Approval_DB(t *testing.T) {
	h := newSelStack(t)
	approver := h.scoped([]string{"assets:read", "scans:read", "scans:approve"}, h.ruleAssets())
	h.holdScans(approver.id)
	scan := h.create(h.owner, "governed", nameRule(ruleOther))
	var req struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(h.want(h.owner, http.MethodPost, "/api/v1/scans/"+scan.ID+"/approval", map[string]any{"justification": "quarterly"}, http.StatusCreated)), &req); err != nil {
		t.Fatal(err)
	}
	h.exec(`UPDATE scan_approval_requests SET changes = jsonb_build_array(jsonb_build_object('field', 'asset_selection', 'before', $2::jsonb, 'after', $2::jsonb)) WHERE id = $1`,
		req.ID, string(nameRule(ruleOther)))

	for name, read := range map[string]string{
		"approval list": "/api/v1/scan-approvals", "approval request": "/api/v1/scan-approvals/" + req.ID, "approval state": "/api/v1/scans/" + scan.ID + "/approval",
	} {
		t.Run(name, func(t *testing.T) {
			body := h.want(approver, http.MethodGet, read, nil, http.StatusOK)
			ruleNameHidden(t, name, body)
			if n := strings.Count(body, `"value_hidden":true`); n != 3 { // the definition, before and after
				t.Errorf("a name is left out in %d places, want 3: %.1500s", n, body)
			}
			ruleNameShown(t, name+" for the owner", h.want(h.owner, http.MethodGet, read, nil, http.StatusOK))
		})
	}
	// The stored request is untouched, and the approver can refuse it.
	refused := h.want(approver, http.MethodPost, "/api/v1/scan-approvals/"+req.ID+"/reject", map[string]any{"note": "a name is left out"}, http.StatusOK)
	ruleNameHidden(t, "refused request", refused)
	if !strings.Contains(refused, `"status":"rejected"`) {
		t.Errorf("not refused: %s", refused)
	}
	ruleNameShown(t, "refused request for the owner", h.want(h.owner, http.MethodGet, "/api/v1/scan-approvals/"+req.ID, nil, http.StatusOK))
}
