package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/taggov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A scan that chooses its targets by tag or filter
// (docs/specs/scan-asset-selection.md), over the real wiring: who may save and
// edit one, what the answers carry, what an approval covers, and which tags
// become governed.

type selPerson struct {
	id    shared.ID
	token string
}

type selStack struct {
	*xoStack
	owner selPerson // the organization's owner
}

func newSelStack(t *testing.T) *selStack {
	h := newXOStack(t)
	h.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status) VALUES ($1, 'domain', '*.sel.example.com', 'active')`, h.tenantA.String())
	return &selStack{xoStack: h, owner: selPerson{h.userA, h.tokenA}}
}

// scoped adds a member of organization A with perms who sees only assets.
func (h *selStack) scoped(perms []string, assets ...shared.ID) selPerson {
	h.t.Helper()
	tok := h.memberToken(perms...)
	claims, err := h.gen.ValidateToken(tok)
	if err != nil {
		h.t.Fatal(err)
	}
	p := selPerson{token: tok}
	if p.id, err = shared.IDFromString(claims.UserID); err != nil {
		h.t.Fatal(err)
	}
	h.exec(`UPDATE roles SET has_full_data_access = false WHERE id IN (SELECT role_id FROM user_roles WHERE user_id = $1)`, p.id.String())
	for _, a := range assets {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			p.id.String(), h.tenantA.String(), a.String())
	}
	return p
}

func (h *selStack) asset(tenant shared.ID, name string, tags ...string) shared.ID {
	h.t.Helper()
	id := shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, tags, criticality) VALUES ($1, $2, $3, 'domain', string_to_array($4, ','), 'low')`,
		id.String(), tenant.String(), name, strings.Join(tags, ","))
	return id
}

func tagRule(tag string) json.RawMessage {
	return json.RawMessage(`{"v":1,"filter":{"field":"tag","op":"in","value":["` + tag + `"]}}`)
}

type selScan struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Rule     json.RawMessage `json:"asset_selection"`
	Matched  *int            `json:"asset_selection_matched"`
	Empty    *string         `json:"asset_selection_empty_since"`
	Schedule string          `json:"schedule_type"`
	Targets  []string        `json:"targets"`
	Owner    string          `json:"created_by"`
}

func (h *selStack) want(who selPerson, method, path string, body any, status int) string {
	h.t.Helper()
	code, out := h.call(who.token, method, path, body)
	if code != status {
		h.t.Fatalf("%s %s: status %d, want %d: %s", method, path, code, status, out)
	}
	return out
}

func (h *selStack) scan(out string) selScan {
	h.t.Helper()
	var s selScan
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		h.t.Fatalf("%v: %s", err, out)
	}
	return s
}

func scanForm(name string, rule json.RawMessage) map[string]any {
	return map[string]any{"name": name, "scan_type": "single", "scanner_name": "nuclei", "asset_selection": rule}
}

func (h *selStack) create(who selPerson, name string, rule json.RawMessage) selScan {
	h.t.Helper()
	return h.scan(h.want(who, http.MethodPost, "/api/v1/scans", scanForm(name, rule), http.StatusCreated))
}

func codeOf(body string) string {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(body), &e)
	return e.Code
}

var scanWriter = []string{"assets:read", "scans:read", "scans:write", "scans:execute"} //nolint:gochecknoglobals // test fixture

// R1, R3, R17, R18: a scan with only a rule is saved with the rule, never with
// its matches; the answers say how many there are; an update that does not name
// the rule keeps it, null removes it, and the last target cannot be removed.
func TestScanSelection_SaveReadEdit_DB(t *testing.T) {
	h := newSelStack(t)
	h.asset(h.tenantA, "a.sel.example.com", "env:sel")
	h.asset(h.tenantA, "b.sel.example.com", "env:sel")
	h.asset(h.tenantB, "other.sel.example.com", "env:sel")

	s := h.create(h.owner, "by tag", tagRule("env:sel"))
	if s.Matched == nil || *s.Matched != 2 || len(s.Targets) != 0 {
		t.Fatalf("created: %+v", s)
	}
	path := "/api/v1/scans/" + s.ID
	got := h.scan(h.want(h.owner, http.MethodGet, path, nil, http.StatusOK))
	if !strings.Contains(string(got.Rule), "env:sel") || strings.Contains(string(got.Rule), "sel.example.com") || got.Matched != nil {
		t.Fatalf("read back: %+v rule %s", got, got.Rule)
	}

	got = h.scan(h.want(h.owner, http.MethodPut, path, map[string]any{"name": "renamed"}, http.StatusOK))
	if got.Name != "renamed" || !strings.Contains(string(got.Rule), "env:sel") {
		t.Fatalf("an edit of the name changed the rule: %+v", got)
	}
	if code, body := h.call(h.owner.token, http.MethodPut, path, map[string]any{"asset_selection": nil}); code != http.StatusBadRequest {
		t.Fatalf("removing the only target: %d %s", code, body)
	}
	got = h.scan(h.want(h.owner, http.MethodPut, path, map[string]any{"asset_selection": nil, "targets": []string{"typed.sel.example.com"}}, http.StatusOK))
	if len(got.Rule) != 0 || !slices.Equal(got.Targets, []string{"typed.sel.example.com"}) {
		t.Fatalf("rule replaced by a target: %+v", got)
	}
	got = h.scan(h.want(h.owner, http.MethodPut, path, map[string]any{"asset_selection": tagRule("env:none"), "targets": []string{}}, http.StatusOK))
	if got.Matched == nil || *got.Matched != 0 || len(got.Targets) != 0 {
		t.Fatalf("a rule that matches nothing is saved: %+v", got)
	}

	h.exec(`UPDATE scans SET asset_selection_empty_since = '2026-01-02T03:04:05Z' WHERE id = $1`, s.ID)
	if got := h.scan(h.want(h.owner, http.MethodGet, path, nil, http.StatusOK)); got.Empty == nil || *got.Empty != "2026-01-02T03:04:05Z" {
		t.Fatalf("matched nothing since: %v", got.Empty)
	}
	if list := h.want(h.owner, http.MethodGet, "/api/v1/scans", nil, http.StatusOK); !strings.Contains(list, `"asset_selection_empty_since":"2026-01-02T03:04:05Z"`) {
		t.Fatalf("the list does not say it: %s", list)
	}

	var changes int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE resource_id = $1
		AND metadata->>'asset_selection_before' LIKE '%env:sel%' AND metadata->>'asset_selection' = ''`, s.ID).Scan(&changes); err != nil || changes != 1 {
		t.Fatalf("removing the rule is audited %d times (%v)", changes, err)
	}
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE resource_id = $1
		AND metadata->>'asset_selection_before' = '' AND metadata->>'asset_selection' LIKE '%env:sel%'`, s.ID).Scan(&changes); err != nil || changes != 1 {
		t.Fatalf("creating the rule is audited %d times (%v)", changes, err)
	}
}

// R1, R2, R5, R16 (scenarios 5, 17, 18): bad rules, other organizations and
// callers who may not read assets are refused before anything is saved.
func TestScanSelection_Refusals_DB(t *testing.T) {
	h := newSelStack(t)
	mine := h.create(h.owner, "mine", tagRule("env:sel"))
	const secret = "zz-secret-zz"
	bad := func(name string, rule string) {
		t.Helper()
		for _, c := range []struct {
			method, path string
			body         map[string]any
		}{
			{http.MethodPost, "/api/v1/scans", scanForm("bad", json.RawMessage(rule))},
			{http.MethodPut, "/api/v1/scans/" + mine.ID, map[string]any{"asset_selection": json.RawMessage(rule)}},
		} {
			code, body := h.call(h.owner.token, c.method, c.path, c.body)
			if code != http.StatusBadRequest || strings.Contains(body, secret) {
				t.Errorf("%s, %s: %d %s", name, c.method, code, body)
			}
		}
	}
	bad("empty", `{"v":1,"filter":{}}`)
	bad("not a rule", `"x"`)
	bad("other field", `{"v":1,"filter":{"field":"last_seen","op":"gte","value":"2026-01-01"}}`)
	bad("unknown field", `{"v":1,"filter":{"field":"nonsense","op":"in","value":["`+secret+`"]}}`)
	bad("search text", `{"v":1,"filter":{"field":"tag","op":"in","value":["x"]},"q":"`+secret+`"}`)

	unit := shared.NewID()
	h.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'Other unit')`, unit.String(), h.tenantB.String())
	ask := func(id shared.ID) string {
		_, body := h.call(h.owner.token, http.MethodPost, "/api/v1/scans", scanForm("unit", json.RawMessage(`{"v":1,"filter":{"field":"business_unit","op":"in","value":["`+id.String()+`"]}}`)))
		return codeOf(body)
	}
	if foreign, unknown := ask(unit), ask(shared.NewID()); foreign != unknown || foreign != "SELECTION_INVALID" {
		t.Errorf("foreign unit %q, unknown %q", foreign, unknown)
	}

	noAssets := h.scoped([]string{"scans:read", "scans:write", "scans:execute"})
	for path, body := range map[string]map[string]any{
		"/api/v1/scans":                       scanForm("no assets", tagRule("env:sel")),
		"/api/v1/scans/workflow-preview":      {"scan_workflow_id": shared.NewID().String(), "asset_selection": tagRule("env:sel")},
		"/api/v1/scans/approval-preview":      {"scan_type": "single", "scanner_name": "nuclei", "asset_selection": tagRule("env:sel")},
		"/api/v1/scans/" + mine.ID + "/clone": {"name": "copy"},
		"/api/v1/scans/import":                {"name": "imported", "scan_type": "single", "scanner_name": "nuclei", "asset_selection": tagRule("env:sel")},
	} {
		if code, out := h.call(noAssets.token, http.MethodPost, path, body); code != http.StatusForbidden {
			t.Errorf("%s without assets:read: %d %s", path, code, out)
		}
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM scans WHERE tenant_id = $1`, h.tenantA.String()).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d scans saved (%v), want only the first", n, err)
	}
	if code, body := h.call(h.tokenB, http.MethodPut, "/api/v1/scans/"+mine.ID, map[string]any{"asset_selection": tagRule("x")}); code != http.StatusNotFound {
		t.Errorf("other organization: %d %s", code, body)
	}
}

// R12, scenario 12: only the owner, or someone who sees the whole
// organization, edits a scan with a rule or gives one to a scan; anyone may
// clone it, and the copy counts what they see.
func TestScanSelection_WhoMayEdit_DB(t *testing.T) {
	h := newSelStack(t)
	a := h.asset(h.tenantA, "a.sel.example.com", "env:sel")
	h.asset(h.tenantA, "b.sel.example.com", "env:sel")
	member := h.scoped(scanWriter, a)

	scan := h.create(h.owner, "owner's", tagRule("env:sel"))
	path := "/api/v1/scans/" + scan.ID
	before := h.want(h.owner, http.MethodGet, path, nil, http.StatusOK)
	for name, body := range map[string]map[string]any{
		"rule":     {"asset_selection": tagRule("env:other")},
		"removal":  {"asset_selection": nil, "targets": []string{"x.example.com"}},
		"scanner":  {"scanner_name": "httpx"},
		"schedule": {"schedule_type": "daily"},
	} {
		code, out := h.call(member.token, http.MethodPut, path, body)
		if code != http.StatusForbidden || codeOf(out) != "SELECTION_EDIT_REFUSED" {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if after := h.want(h.owner, http.MethodGet, path, nil, http.StatusOK); after != before {
		t.Errorf("a refused edit changed the scan:\n%s\n%s", before, after)
	}

	// Giving a rule to someone else's scan would run it with the owner's eyes.
	plain := h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans",
		map[string]any{"name": "plain", "scan_type": "single", "scanner_name": "nuclei", "targets": []string{"typed.sel.example.com"}}, http.StatusCreated))
	if code, out := h.call(member.token, http.MethodPut, "/api/v1/scans/"+plain.ID, map[string]any{"asset_selection": tagRule("env:sel")}); code != http.StatusForbidden {
		t.Errorf("a rule for someone else's scan: %d %s", code, out)
	}

	clone := h.scan(h.want(member, http.MethodPost, path+"/clone", map[string]any{"name": "mine"}, http.StatusCreated))
	if clone.Matched == nil || *clone.Matched != 1 || clone.Owner != member.id.String() || !strings.Contains(string(clone.Rule), "env:sel") {
		t.Fatalf("clone: %+v", clone)
	}
	h.want(member, http.MethodPut, "/api/v1/scans/"+clone.ID, map[string]any{"schedule_type": "daily", "schedule_time": "03:00"}, http.StatusOK)

	// Someone who sees everything edits the member's scan; it still counts
	// what the member sees.
	wide := selPerson{token: h.memberToken(scanWriter...)}
	got := h.scan(h.want(wide, http.MethodPut, "/api/v1/scans/"+clone.ID, map[string]any{"asset_selection": tagRule("env:sel")}, http.StatusOK))
	if got.Matched == nil || *got.Matched != 1 {
		t.Fatalf("edited by someone who sees more: %+v", got)
	}
}

// R18: an export carries the rule and an import resolves it as the importer.
func TestScanSelection_ExportImport_DB(t *testing.T) {
	h := newSelStack(t)
	a := h.asset(h.tenantA, "a.sel.example.com", "env:sel")
	h.asset(h.tenantA, "b.sel.example.com", "env:sel")
	member := h.scoped(scanWriter, a)
	scan := h.create(h.owner, "exported", tagRule("env:sel"))

	file := h.want(h.owner, http.MethodGet, "/api/v1/scans/"+scan.ID+"/export", nil, http.StatusOK)
	if !strings.Contains(file, `"asset_selection"`) || !strings.Contains(file, "env:sel") {
		t.Fatalf("export: %s", file)
	}
	got := h.scan(h.want(member, http.MethodPost, "/api/v1/scans/import", strings.Replace(file, `"exported"`, `"imported"`, 1), http.StatusCreated))
	if got.Matched == nil || *got.Matched != 1 || got.Owner != member.id.String() {
		t.Fatalf("import: %+v", got)
	}

	// A rule that cannot be read is neither exported nor cloned as no rule.
	h.exec(`UPDATE scans SET asset_selection = '{"v":1,"filter":{"field":"gone","op":"in","value":["x"]}}', targets = ARRAY['typed.sel.example.com'] WHERE id = $1`, scan.ID)
	for _, c := range [][2]string{{http.MethodGet, "/export"}, {http.MethodPost, "/clone"}} {
		code, body := h.call(h.owner.token, c[0], "/api/v1/scans/"+scan.ID+c[1], map[string]any{"name": "copy"})
		if code != http.StatusBadRequest || codeOf(body) != "SELECTION_INVALID" {
			t.Errorf("%s of an unreadable rule: %d %s", c[1], code, body)
		}
	}
}

// R13, scenarios 13 and 14: an approval covers the rule and its owner, not the
// matches; the approval rules read what the rule matches, for a saved scan and
// for the form.
func TestScanSelection_Approval_DB(t *testing.T) {
	h := newSelStack(t)
	h.asset(h.tenantA, "a.sel.example.com", "env:sel", "team:x")
	ctx := context.Background()
	digest := func(id string) (string, int, []string, string) {
		t.Helper()
		sid, _ := shared.IDFromString(id)
		sc, _, off, err := h.services.Scan.GovernanceSubject(ctx, h.tenantA, sid)
		if err != nil {
			t.Fatal(err)
		}
		if off.TargetCount != 0 {
			t.Errorf("approvals are off, but %d targets were counted", off.TargetCount)
		}
		def, facts, err := h.services.Scan.GovernanceSubjectOf(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		return def.Digest(), facts.TargetCount, facts.AssetTags, facts.MaxCriticality
	}
	scan := h.create(h.owner, "governed", tagRule("env:sel"))
	approved, n, tags, crit := digest(scan.ID)
	if n != 1 || !slices.Contains(tags, "team:x") || crit != "low" {
		t.Fatalf("facts: %d %v %s", n, tags, crit)
	}

	b := h.asset(h.tenantA, "b.sel.example.com", "env:sel")
	h.exec(`UPDATE assets SET criticality = 'critical' WHERE id = $1`, b.String())
	d, n, _, crit := digest(scan.ID)
	if d != approved {
		t.Error("new matches need a new approval")
	}
	if n != 2 || crit != "critical" {
		t.Errorf("the rules do not read the new match: %d %s", n, crit)
	}
	h.exec(`UPDATE scans SET created_by = $2 WHERE id = $1`, scan.ID, h.scoped(scanWriter, b).id.String())
	if d, n, _, _ := digest(scan.ID); d == approved || n != 1 {
		t.Errorf("another owner is covered by the approval (%v), or counts what the first one saw (%d)", d == approved, n)
	}
	h.exec(`UPDATE scans SET created_by = $2 WHERE id = $1`, scan.ID, h.userA.String())
	h.want(h.owner, http.MethodPut, "/api/v1/scans/"+scan.ID, map[string]any{"asset_selection": tagRule("team:x")}, http.StatusOK)
	if d, _, _, _ := digest(scan.ID); d == approved {
		t.Error("another rule is covered by the approval")
	}

	// An owner who left: the page still says what an approval would cover.
	h.exec(`UPDATE scans SET created_by = NULL WHERE id = $1`, scan.ID)
	if _, n, _, _ := digest(scan.ID); n != 0 {
		t.Errorf("a scan without an owner has %d targets", n)
	}
	h.want(h.owner, http.MethodPost, "/api/v1/scans/approval-preview",
		map[string]any{"scan_type": "single", "scanner_name": "nuclei", "asset_selection": tagRule("env:sel")}, http.StatusOK)
}

// R14, scenarios 15 and 16: a tag a scan's rule reads is changed by people who
// may edit scans; an import may add one the rule includes, never one it
// excludes, and the strictest use of a tag wins.
func TestScanSelection_GovernsTags_DB(t *testing.T) {
	h := newSelStack(t)
	ctx := context.Background()
	governed := func(tenant shared.ID) taggov.Set {
		t.Helper()
		set, err := h.services.TagGovernor.For(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	governed(h.tenantA) // cached before the scan exists: saving it must drop the cache
	scan := h.create(h.owner, "except", json.RawMessage(`{"v":1,"filter":{"all":[
		{"field":"tag","op":"in","value":["sel:prod"]},{"not":{"field":"tag","op":"in","value":["sel:retired"]}}]}}`))

	editor := h.scoped([]string{"assets:read", "assets:write"})
	h.exec(`UPDATE roles SET has_full_data_access = true WHERE id IN (SELECT role_id FROM user_roles WHERE user_id = $1)`, editor.id.String())
	scanEditor := selPerson{token: h.memberToken("assets:read", "assets:write", "scans:write")}
	target := h.asset(h.tenantA, "tagged.sel.example.com")
	for _, tag := range []string{"sel:prod", "sel:retired"} {
		h.want(editor, http.MethodPut, "/api/v1/assets/"+target.String(), map[string]any{"tags_add": []string{tag}}, http.StatusForbidden)
		h.want(scanEditor, http.MethodPut, "/api/v1/assets/"+target.String(), map[string]any{"tags_add": []string{tag}}, http.StatusOK)
	}
	imports := func(tag string) bool {
		_, ok := taggov.ImportAllow(governed(h.tenantA), nil)(tag)
		return ok
	}
	if !imports("sel:prod") || imports("sel:retired") || !imports("sel:other") {
		t.Fatalf("imports: prod %v, retired %v, other %v", imports("sel:prod"), imports("sel:retired"), imports("sel:other"))
	}
	if governed(h.tenantB).Protected("sel:prod") {
		t.Error("a scan of one organization governs the tags of another")
	}

	team := shared.NewID()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, team.String(), h.tenantA.String(), "t-"+team.String())
	h.exec(`INSERT INTO group_asset_scope_rules (tenant_id, group_id, name, rule_type, match_tags) VALUES ($1, $2, 'r', 'tag_match', ARRAY['sel:prod'])`,
		h.tenantA.String(), team.String())
	h.services.TagGovernor.Invalidate(h.tenantA)
	if imports("sel:prod") {
		t.Error("an import sets a tag that gives a team access")
	}
	h.exec(`DELETE FROM group_asset_scope_rules WHERE group_id = $1`, team.String())
	h.services.TagGovernor.Invalidate(h.tenantA)
	if !imports("sel:prod") {
		t.Error("the tag stays closed after the team rule is gone")
	}

	h.want(h.owner, http.MethodDelete, "/api/v1/scans/"+scan.ID, nil, http.StatusNoContent)
	if governed(h.tenantA).Protected("sel:prod") {
		t.Error("a deleted scan still governs the tag")
	}
}

// R18: the workflow preview resolves the rule as the caller.
func TestScanSelection_WorkflowPreview_DB(t *testing.T) {
	h := newSelStack(t)
	a := h.asset(h.tenantA, "a.sel.example.com", "env:sel")
	h.asset(h.tenantA, "hidden.sel.example.com", "env:sel")
	member := h.scoped(scanWriter, a)
	var wf string
	if err := h.db.QueryRowContext(context.Background(), `SELECT w.id::text FROM scan_workflows w WHERE w.is_system_template AND w.is_active
		AND w.retired_at IS NULL AND EXISTS (SELECT 1 FROM scan_workflow_steps s WHERE s.scan_workflow_id = w.id) ORDER BY w.id LIMIT 1`).Scan(&wf); err != nil {
		t.Fatal(err)
	}
	out := h.want(member, http.MethodPost, "/api/v1/scans/workflow-preview", map[string]any{"scan_workflow_id": wf, "asset_selection": tagRule("env:sel")}, http.StatusOK)
	if strings.Contains(out, "hidden.sel") || !strings.Contains(out, "a.sel.example.com") {
		t.Fatalf("preview as the member: %s", out)
	}
	if code, body := h.call(member.token, http.MethodPost, "/api/v1/scans/workflow-preview", map[string]any{"scan_workflow_id": wf, "asset_selection": json.RawMessage(`{"v":1,"filter":{}}`)}); code != http.StatusBadRequest {
		t.Fatalf("bad rule: %d %s", code, body)
	}
}

// R4, R5, R8, R15, scenarios 1, 4 and 8: "Run now" resolves the rule again;
// the run keeps what it found then, a starter who sees less sends less and
// learns a number only, and a run without a match is refused and marked.
func TestScanSelection_Run_DB(t *testing.T) {
	h := newSelStack(t)
	a := h.asset(h.tenantA, "a.sel.example.com", "env:sel")
	h.asset(h.tenantA, "hidden.sel.example.com", "env:sel")
	sensor := shared.NewID().String()
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix,
		last_seen_at, heartbeat_interval_seconds, heartbeat_due_at, reported_tools, reported_tool_names, reported_at, trust_level)
		VALUES ($1::uuid, $2, 's', 'worker', 'active', 'online', 'daemon', 'h-' || $1::text, 'octs_tst', now(), 60, now() + interval '60 seconds',
		'[{"name":"nuclei","version":"3.4.2","installed":true}]', ARRAY['nuclei'], now(), 'trusted')`, sensor, h.tenantA.String())
	h.exec(`UPDATE sensor_grants SET job_types = NULL, tools = NULL, capabilities = NULL, tier_ceiling = 2,
		target_network = 'any', target_cidrs = NULL, target_domains = NULL WHERE sensor_id = $1`, sensor)
	member := h.scoped(scanWriter, a)
	form := scanForm("run", tagRule("env:sel"))
	form["target_options"] = map[string]any{"include_unresolved": true} // the test names are not in DNS
	scan := h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans", form, http.StatusCreated))
	type run struct {
		ID        string `json:"id"`
		Selection *struct {
			Rule     json.RawMessage `json:"rule"`
			OwnerID  string          `json:"owner_id"`
			Matched  int             `json:"matched"`
			Withheld int             `json:"withheld"`
			SHA      string          `json:"assets_sha256"`
		} `json:"selection"`
		Dispatch struct {
			Resolved int `json:"resolved_target_count"`
		} `json:"dispatch"`
	}
	start := func(who selPerson) run {
		t.Helper()
		var r run
		if err := json.Unmarshal([]byte(h.want(who, http.MethodPost, "/api/v1/scans/"+scan.ID+"/trigger", map[string]any{}, http.StatusCreated)), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := start(h.owner)
	if first.Selection == nil || first.Selection.Matched != 2 || first.Selection.OwnerID != h.userA.String() || len(first.Selection.SHA) != 64 {
		t.Fatalf("first run: %+v", first.Selection)
	}
	second := start(member)
	if second.Selection == nil || second.Selection.Matched != 2 || second.Selection.Withheld != 1 {
		t.Fatalf("started by someone who sees one asset: %+v", second.Selection)
	}
	if out := h.want(member, http.MethodGet, "/api/v1/scan-runs/"+second.ID, nil, http.StatusOK); strings.Contains(out, "hidden.sel") {
		t.Fatalf("the run names an asset its starter cannot see: %s", out)
	}
	h.asset(h.tenantA, "new.sel.example.com", "env:sel")
	if third := start(h.owner); third.Selection.Matched != 3 {
		t.Fatalf("a new asset is not in the next run: %+v", third.Selection)
	}
	if out := h.want(h.owner, http.MethodGet, "/api/v1/scan-runs/"+first.ID, nil, http.StatusOK); !strings.Contains(out, `"matched":2`) {
		t.Fatalf("the first run no longer shows its own matches: %s", out)
	}

	h.exec(`UPDATE assets SET tags = '{}' WHERE tenant_id = $1`, h.tenantA.String())
	if code, out := h.call(h.owner.token, http.MethodPost, "/api/v1/scans/"+scan.ID+"/trigger", map[string]any{}); code != http.StatusBadRequest || codeOf(out) != "SELECTION_NO_MATCH" {
		t.Fatalf("no match: %d %s", code, out)
	}
	if got := h.scan(h.want(h.owner, http.MethodGet, "/api/v1/scans/"+scan.ID, nil, http.StatusOK)); got.Empty == nil {
		t.Fatal("the scan does not say since when it matches nothing")
	}

	rows, err := h.db.QueryContext(context.Background(), `SELECT result, metadata->>'asset_selection' LIKE '%env:sel%', metadata->>'asset_selection_owner',
		metadata->>'assets_matched', metadata->>'assets_withheld', metadata->>'targets_sent', metadata::text LIKE '%sel.example.com%'
		FROM audit_logs WHERE resource_id = $1 AND action = 'scan_config.triggered' ORDER BY logged_at`, scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var result, owner, matched, withheld, sent string
		var rule, names bool
		if err := rows.Scan(&result, &rule, &owner, &matched, &withheld, &sent, &names); err != nil {
			t.Fatal(err)
		}
		if !rule || owner != h.userA.String() || names {
			t.Errorf("entry: rule %v, owner %s, names an asset %v", rule, owner, names)
		}
		got = append(got, strings.Join([]string{result, matched, withheld, sent}, " "))
	}
	if want := []string{"success 2 0 2", "success 2 1 1", "success 3 0 3", "failure 0 0 0"}; rows.Err() != nil || !slices.Equal(got, want) {
		t.Fatalf("audit (result, matched, withheld, sent): %q, want %q (%v)", got, want, rows.Err())
	}
}
