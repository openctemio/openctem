package server

// The in-product assistant over the whole stack: the real router, tenant
// middleware chain, signed tokens, services, a migrated database and Redis.
// Only the AI provider is replaced, by a script, so each test sees exactly
// what was sent to it (docs/architecture/ai-assistant.md).

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aiaccess"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/jwt"
)

// scriptedModel answers each call with the next turn; a turn may act first
// (revoke a right between two calls, wait).
type scriptedModel struct {
	mu    sync.Mutex
	turns []func(ctx context.Context) string
	sent  []string
}

func (m *scriptedModel) CreateProviderForTenant(string, tenant.AISettings) (llm.Provider, error) {
	return m, nil
}
func (m *scriptedModel) Name() string    { return "scripted" }
func (m *scriptedModel) Model() string   { return "scripted-1" }
func (m *scriptedModel) Validate() error { return nil }
func (m *scriptedModel) Complete(ctx context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, error) {
	m.mu.Lock()
	i := len(m.sent)
	m.sent = append(m.sent, req.UserPrompt)
	m.mu.Unlock()
	if i >= len(m.turns) {
		return &llm.CompletionResponse{Content: `{"answer":"ok"}`, PromptTokens: 10, CompletionTokens: 1}, nil
	}
	out := m.turns[i](ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return &llm.CompletionResponse{Content: out, PromptTokens: 10, CompletionTokens: 1}, nil
}

func (m *scriptedModel) script(turns ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent, m.turns = nil, nil
	for _, t := range turns {
		switch v := t.(type) {
		case string:
			m.turns = append(m.turns, func(context.Context) string { return v })
		case func(context.Context) string:
			m.turns = append(m.turns, v)
		}
	}
}

func (m *scriptedModel) prompts() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.sent)
}

func callTool(name string, args map[string]any) string {
	b, _ := json.Marshal(map[string]any{"tool": name, "args": args})
	return string(b)
}

func answerWith(text string) string {
	b, _ := json.Marshal(map[string]string{"answer": text})
	return string(b)
}

type assistantRig struct {
	*xoStack
	model *scriptedModel
	// tokens by person: admin (organization owner), member (its data scope is
	// asset in), narrow (assets:read only, same scope), foreign (owner of B).
	tokens   map[string]string
	users    map[string]shared.ID
	sessions map[string]string

	assetIn, assetOut, assetB       string
	findingIn, findingOut, findingB string
	scanA, scanB                    string
}

func newAssistantRig(t *testing.T) *assistantRig {
	h := newXOStack(t)
	r := &assistantRig{xoStack: h, model: &scriptedModel{}, tokens: map[string]string{"admin": h.tokenA, "foreign": h.tokenB},
		users: map[string]shared.ID{"admin": h.userA, "foreign": h.userB}, sessions: map[string]string{"admin": h.sessionA, "foreign": h.sessionB}}
	h.services.TenantAI.SetTenantProviders(r.model)
	r.assetIn, r.assetOut, r.assetB = h.seedAsset(h.tenantA), h.seedAsset(h.tenantA), h.seedAsset(h.tenantB)
	r.findingIn, r.findingOut, r.findingB = h.seedFinding(h.tenantA, r.assetIn), h.seedFinding(h.tenantA, r.assetOut), h.seedFinding(h.tenantB, r.assetB)
	r.scanA, r.scanB = h.seedScan(h.tenantA), h.seedScan(h.tenantB)
	for _, tn := range []shared.ID{h.tenantA, h.tenantB} {
		h.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by, assistant)
			VALUES ($1, 'own', 'openai_compatible', 'https://ai.example.com/v1', 'm', now(), 'test', '{"enabled":true}')
			ON CONFLICT (tenant_id) DO UPDATE SET source = 'own', provider = 'openai_compatible', base_url = excluded.base_url,
				model = 'm', enabled_at = now(), assistant = excluded.assistant`, tn.String())
	}
	r.addPerson("member", "findings:read", "assets:read", "scans:read", "sensors:read", "findings:vulnerabilities:read")
	r.addPerson("narrow", "assets:read")
	r.useAI(h.tenantA, h.userA, aiaccessdom.Use, r.users["admin"], r.users["member"], r.users["narrow"])
	r.useAI(h.tenantB, h.userB, aiaccessdom.Use, r.users["foreign"])
	return r
}

// useAI puts people on the list of who can use AI, or takes them off it.
func (h *xoStack) useAI(tenant, by shared.ID, level aiaccessdom.Level, people ...shared.ID) {
	h.t.Helper()
	who := make([]aiaccessdom.Subject, len(people))
	for i, p := range people {
		who[i] = aiaccessdom.Person(p)
	}
	_, err := h.services.AIAccess.Change(context.Background(), auditapp.AuditContext{TenantID: tenant.String(), ActorID: by.String()},
		aiaccess.ChangeInput{Level: level, Who: who})
	if err != nil {
		h.t.Fatalf("who can use AI: %v", err)
	}
}

func (r *assistantRig) addPerson(name string, perms ...string) {
	id, role := shared.NewID(), r.seedRole(r.tenantA)
	r.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, id.String(), id.String()+"@xo.test", name)
	r.t.Cleanup(func() {
		_, _ = r.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String())
	})
	r.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, id.String(), r.tenantA.String())
	for _, p := range perms {
		r.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role, p)
	}
	r.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, id.String(), r.tenantA.String())
	r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, id.String(), r.tenantA.String(), role)
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		id.String(), r.tenantA.String(), r.assetIn)
	sess := r.seedSession(id)
	tok, err := r.gen.GenerateTenantScopedAccessToken(id.String(), id.String()+"@xo.test", name, sess,
		jwt.TenantMembership{TenantID: r.tenantA.String(), TenantSlug: r.slugA, Role: "member"}, false, 0, "password")
	if err != nil {
		r.t.Fatal(err)
	}
	r.users[name], r.sessions[name], r.tokens[name] = id, sess, tok.AccessToken
}

type streamEvent struct {
	name string
	data string
	at   time.Duration
}

type assistantAnswer struct {
	Content string `json:"content"`
	Status  string `json:"status"`
	AI      bool   `json:"ai"`
	Hidden  bool   `json:"hidden"`
	LeftOut bool   `json:"left_out"`
	Steps   []struct {
		Tool, Error, Needs, List string
	} `json:"steps"`
	Citations []struct {
		Type, ID, Label, Href string
	} `json:"citations"`
}

func (r *assistantRig) start(who string) string {
	r.t.Helper()
	status, body := r.call(r.tokens[who], http.MethodPost, "/api/v1/assistant/conversations", `{"question":"first"}`)
	if status != http.StatusCreated {
		r.t.Fatalf("start as %s = %d %.300s", who, status, body)
	}
	var c struct{ ID string }
	_ = json.Unmarshal([]byte(body), &c)
	return c.ID
}

// stream asks and reads the events as they arrive.
func (r *assistantRig) stream(ctx context.Context, who, conv, question string) (int, []streamEvent) {
	r.t.Helper()
	body, _ := json.Marshal(map[string]string{"question": question})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, r.srv.URL+"/api/v1/assistant/conversations/"+conv+"/messages", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.tokens[who])
	begin := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	var events []streamEvent
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	var cur streamEvent
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			cur.name = line[7:]
		case strings.HasPrefix(line, "data: "):
			cur.data, cur.at = line[6:], time.Since(begin)
			events = append(events, cur)
			cur = streamEvent{}
		case resp.StatusCode != http.StatusOK:
			events = append(events, streamEvent{name: "body", data: line})
		}
	}
	return resp.StatusCode, events
}

func (r *assistantRig) ask(who, conv, question string) (assistantAnswer, []streamEvent) {
	r.t.Helper()
	status, events := r.stream(context.Background(), who, conv, question)
	if status != http.StatusOK || len(events) == 0 || events[len(events)-1].name != "done" {
		r.t.Fatalf("ask as %s = %d %+v", who, status, events)
	}
	var a assistantAnswer
	for _, e := range events {
		if e.name == "answer" {
			if err := json.Unmarshal([]byte(e.data), &a); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	return a, events
}

func errorCode(events []streamEvent) string {
	for _, e := range events {
		if e.name == "error" {
			var c struct{ Code string }
			_ = json.Unmarshal([]byte(e.data), &c)
			return c.Code
		}
	}
	return ""
}

// present lists which of the seeded records a text names.
func (r *assistantRig) present(text string) []string {
	var out []string
	for name, id := range map[string]string{"assetIn": r.assetIn, "assetOut": r.assetOut, "assetB": r.assetB,
		"findingIn": r.findingIn, "findingOut": r.findingOut, "findingB": r.findingB, "scanA": r.scanA, "scanB": r.scanB} {
		if strings.Contains(text, id) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Same person, same question: a tool shows the model exactly the records the
// REST endpoint returns that person, for an administrator, a member with a
// data scope and a person without the permission.
func TestAssistant_ToolsReadWhatTheirRESTTwinReturns(t *testing.T) {
	r := newAssistantRig(t)
	for _, tc := range []struct {
		tool string
		args map[string]any
		rest string
		of   string // the record kind compared
	}{
		{"list_findings", map[string]any{"limit": 100}, "/api/v1/findings?per_page=100", "finding"},
		{"get_finding", map[string]any{"finding_id": r.findingIn}, "/api/v1/findings/" + r.findingIn, "finding"},
		{"get_finding", map[string]any{"finding_id": r.findingOut}, "/api/v1/findings/" + r.findingOut, "finding"},
		{"get_finding", map[string]any{"finding_id": r.findingB}, "/api/v1/findings/" + r.findingB, "finding"},
		{"explain_finding_priority", map[string]any{"finding_id": r.findingOut}, "/api/v1/findings/" + r.findingOut + "/priority-explanation", ""},
		{"finding_stats", nil, "/api/v1/findings/stats", ""},
		{"list_assets", map[string]any{"limit": 100}, "/api/v1/assets?per_page=100", "asset"},
		{"search_assets", map[string]any{"query": xoMarker, "limit": 100}, "/api/v1/assets?per_page=100&q=" + url.QueryEscape(xoMarker), "asset"},
		{"get_asset", map[string]any{"asset_id": r.assetIn}, "/api/v1/assets/" + r.assetIn, "asset"},
		{"get_asset", map[string]any{"asset_id": r.assetOut}, "/api/v1/assets/" + r.assetOut, "asset"},
		{"get_asset", map[string]any{"asset_id": r.assetB}, "/api/v1/assets/" + r.assetB, "asset"},
		{"list_scans", map[string]any{"limit": 100}, "/api/v1/scans?per_page=100", "scan"},
		{"list_sensors", nil, "/api/v1/sensors", ""},
		{"scope_summary", nil, "/api/v1/scope/stats", ""},
	} {
		for _, who := range []string{"admin", "member", "narrow"} {
			t.Run(fmt.Sprintf("%s %s", tc.tool, who), func(t *testing.T) {
				r.t = t
				status, rest := r.call(r.tokens[who], http.MethodGet, tc.rest, nil)
				r.model.script(callTool(tc.tool, tc.args), answerWith("ok"))
				a, events := r.ask(who, r.start(who), "Show me.")
				prompts := r.model.prompts()
				if len(a.Steps) == 1 && a.Steps[0].Needs != "" {
					// The product says which permission is missing; nothing was read.
					// (REST answers some of these reads 404 instead of 403.)
					if status == http.StatusOK || len(prompts) != 1 || a.Content != "" || a.Steps[0].Tool != tc.tool {
						t.Errorf("REST answers %d, the assistant: %+v", status, a)
					}
					return
				}
				if len(prompts) < 2 {
					t.Fatalf("the tool did not run: %+v", events)
				}
				_, result, _ := strings.Cut(prompts[1], "\nResult: ")
				_, body, _ := strings.Cut(result, ">")
				failed := strings.HasPrefix(body, `{"error":`)
				if failed != (status != http.StatusOK) {
					t.Fatalf("REST answered %d, the tool said %.300s", status, result)
				}
				if status != http.StatusOK {
					if strings.Contains(result, xoMarker) {
						t.Errorf("a refused call shows data: %.300s", result)
					}
					return
				}
				kind := func(in []string) (out []string) {
					for _, n := range in {
						if tc.of != "" && strings.HasPrefix(n, tc.of) {
							out = append(out, n)
						}
					}
					return out
				}
				if got, want := kind(r.present(result)), kind(r.present(rest)); !slices.Equal(got, want) {
					t.Errorf("the tool shows %v, REST returns %v", got, want)
				}
				if leaked := r.present(result); slices.Contains(leaked, "findingB") || slices.Contains(leaked, "assetB") || slices.Contains(leaked, "scanB") {
					t.Errorf("another organization's record: %v", leaked)
				}
			})
		}
	}
}

// R1: each part of an asset is a read of its own, with that read's permission,
// data scope and defaults; the scope check follows its module.
func TestAssistant_AssetPartsAndScopeCheck(t *testing.T) {
	r := newAssistantRig(t)
	result := func(who, tool string, args map[string]any) string {
		t.Helper()
		r.model.script(callTool(tool, args), answerWith("ok"))
		r.ask(who, r.start(who), "q")
		p := r.model.prompts()
		return p[1][strings.LastIndex(p[1], "\nResult: "):]
	}
	asset := map[string]any{"asset_id": r.assetIn}
	if out := result("member", "get_asset", asset); !strings.Contains(out, r.findingIn) || !strings.Contains(out, `"coverage"`) {
		t.Errorf("the whole asset: %.900s", out)
	}
	if out := result("narrow", "get_asset", asset); strings.Contains(out, r.findingIn) || !strings.Contains(out, `"findings":{"error":"permission_denied"}`) ||
		!strings.Contains(out, `"coverage"`) {
		t.Errorf("a person who may read assets only: %.900s", out)
	}
	if out := result("member", "get_asset", map[string]any{"asset_id": r.assetIn, "sections": []string{"findings"}}); !strings.Contains(out, r.findingIn) ||
		strings.Contains(out, `"overview"`) {
		t.Errorf("one part: %.900s", out)
	}
	if out := result("member", "search_assets", map[string]any{"cve": "CVE-2024-3400"}); !strings.Contains(out, "unknown argument") {
		t.Errorf("a parameter the tool does not have: %.300s", out)
	}
	scope := map[string]any{"target": "xo.example.com"}
	if out := result("admin", "check_scope", scope); !strings.Contains(out, `"decision"`) {
		t.Errorf("scope check: %.300s", out)
	}
	r.exec(`INSERT INTO tenant_modules (tenant_id, module_id, is_enabled) VALUES ($1, 'scope_config', false)
		ON CONFLICT (tenant_id, module_id) DO UPDATE SET is_enabled = false`, r.tenantA.String())
	r.handlers.ModuleGate.Invalidate(r.tenantA.String())
	if out := result("admin", "check_scope", scope); !strings.Contains(out, "no such tool") {
		t.Errorf("scope check with its module off: %.300s", out)
	}
}

// R26, scenarios 35 and 36: a missing permission is named, in the same words
// whether or not the organization has such data; what is outside the data scope
// is never taken for one.
func TestAssistant_MissingPermissionIsNamed(t *testing.T) {
	r := newAssistantRig(t)
	said := func(turn string) string {
		t.Helper()
		r.model.script(turn, answerWith("ok"))
		a, events := r.ask("narrow", r.start("narrow"), "How many scans run?")
		for _, e := range events {
			if e.name == "error" {
				t.Errorf("an error instead: %s", e.data)
			}
		}
		if a.Content != "" || len(a.Steps) != 1 || a.Steps[0].Needs != "scans:read" || a.Steps[0].Error != "permission_denied" {
			t.Errorf("answer %+v", a)
		}
		b, _ := json.Marshal([]any{a.Content, a.Status, a.Citations, a.Steps})
		return string(b)
	}
	with := said(`{"closed":"scans"}`)
	if byTool := said(callTool("list_scans", nil)); byTool != with {
		t.Errorf("asked by tool: %s, said: %s", byTool, with)
	}
	r.exec(`DELETE FROM scans WHERE tenant_id = $1`, r.tenantA.String())
	if without := said(`{"closed":"scans"}`); without != with {
		t.Errorf("an organization without scans answers differently:\n%s\n%s", with, without)
	}
	if p := r.model.prompts(); strings.Contains(p[0], "scans:read") {
		t.Error("the permission's id went to the provider")
	}
	// Outside the data scope: not found, no permission named.
	r.model.script(callTool("get_finding", map[string]any{"finding_id": r.findingOut}), answerWith("Nothing found in what you can open."))
	a, _ := r.ask("member", r.start("member"), "What is it?")
	if len(a.Steps) != 1 || a.Steps[0].Needs != "" || a.Steps[0].Error != "not_found" || a.Content == "" {
		t.Errorf("out of scope: %+v", a)
	}
}

// R22, scenario 33: the link beside a count opens the console's list with the same
// filter and the same number, or there is none.
func TestAssistant_TheListLinkShowsWhatWasCounted(t *testing.T) {
	r := newAssistantRig(t)
	list := func(who, turn string) string {
		t.Helper()
		r.model.script(turn, answerWith("ok"))
		a, _ := r.ask(who, r.start(who), "q")
		return a.Steps[0].List
	}
	for _, who := range []string{"admin", "member"} {
		for _, turn := range []string{callTool("finding_stats", nil), callTool("list_findings", map[string]any{"limit": 1}), callTool("list_findings", map[string]any{"severity": "high", "search": xoMarker})} {
			href := list(who, turn)
			query, ok := strings.CutPrefix(href, "/findings?")
			if !ok {
				t.Errorf("%s %s: no link (%q)", who, turn, href)
				continue
			}
			_, body := r.call(r.tokens[who], http.MethodGet, "/api/v1/findings?per_page=1&"+query, nil)
			var page struct{ Total int }
			_ = json.Unmarshal([]byte(body), &page)
			p := r.model.prompts()[1]
			if !regexp.MustCompile(fmt.Sprintf(`"(open|total)":%d\b`, page.Total)).MatchString(p) {
				t.Errorf("%s %s: the list has %d, the model was told %.400s", who, turn, page.Total, p[strings.LastIndex(p, "\nResult: "):])
			}
			if strings.Contains(p, "console_list") || strings.Contains(p, href) {
				t.Errorf("the link went to the provider")
			}
		}
	}
	// The page starts with the open ones: a link to resolved ones says "all".
	if href := list("admin", callTool("list_findings", map[string]any{"status": "resolved"})); !strings.Contains(href, "state=all") || !strings.Contains(href, "status=resolved") {
		t.Errorf("resolved ones: %q", href)
	}
	// A filter in the search syntax has no list with the same parameters.
	if href := list("admin", callTool("list_findings", map[string]any{"filter": "severity=high"})); href != "" {
		t.Errorf("a link for the search syntax: %q", href)
	}
}

// A count names no record, and its link names the filter: once the person may no
// longer read findings, a reopened conversation shows neither.
func TestAssistant_TheListLinkGoesWithThePermission(t *testing.T) {
	r := newAssistantRig(t)
	conv := r.start("member")
	r.model.script(callTool("finding_stats", nil), answerWith("Some are open."))
	if a, _ := r.ask("member", conv, "How many are open?"); len(a.Citations) != 0 || !strings.HasPrefix(a.Steps[0].List, "/findings?") {
		t.Fatalf("answer %+v", a)
	}
	r.model.script(callTool("list_assets", nil), answerWith("Assets are there."))
	r.ask("member", conv, "And assets?")

	reopen := func() string {
		t.Helper()
		status, body := r.call(r.tokens["member"], http.MethodGet, "/api/v1/assistant/conversations/"+conv, nil)
		if status != http.StatusOK {
			t.Fatalf("reopen = %d %.300s", status, body)
		}
		return body
	}
	if body := reopen(); !strings.Contains(body, "/findings?") || strings.Contains(body, `"hidden":true`) {
		t.Fatalf("with the permission: %.600s", body)
	}
	r.exec(`DELETE FROM role_permissions WHERE permission_id = 'findings:read'
		AND role_id IN (SELECT role_id FROM user_roles WHERE user_id = $1)`, r.users["member"].String())
	r.services.PermCache.Invalidate(context.Background(), r.tenantA.String(), r.users["member"].String())
	body := reopen()
	if strings.Contains(body, "/findings?") || strings.Contains(body, "Some are open.") || strings.Count(body, `"hidden":true`) != 1 {
		t.Errorf("without the permission: %.600s", body)
	}
	if !strings.Contains(body, "How many are open?") || !strings.Contains(body, "Assets are there.") {
		t.Errorf("the question and the other answer stay: %.600s", body)
	}
}

// R21, scenario 32: only a checked filter without typed text reaches the model.
func TestAssistant_ThePageFilterIsChecked(t *testing.T) {
	r := newAssistantRig(t)
	send := func(filter string) (int, string) {
		t.Helper()
		r.model.script(answerWith("ok"))
		body, _ := json.Marshal(map[string]string{"question": "What is here?", "filter": filter})
		status, out := r.call(r.tokens["member"], http.MethodPost, "/api/v1/assistant/conversations/"+r.start("member")+"/messages", string(body))
		if status != http.StatusOK && len(r.model.prompts()) != 0 {
			t.Errorf("%s: refused, and still sent", filter)
		}
		return status, out
	}
	if status, out := send("severity=critical,high&state=open&sort=-severity"); status != http.StatusOK || !strings.Contains(r.model.prompts()[0], "filtered by severity=critical,high; state=open\n") {
		t.Errorf("%d %.200s %q", status, out, r.model.prompts())
	}
	for _, f := range []string{"q=secret+project", "asset_name=web-01", "severity=worst", "nonsense=1", "severity=high&q=x", "%zz"} {
		if status, out := send(f); status != http.StatusBadRequest {
			t.Errorf("%s: %d %.200s", f, status, out)
		}
	}
}

// A right removed between two tool calls of one answer refuses the next call.
func TestAssistant_RightsAreReadBeforeEveryCall(t *testing.T) {
	r := newAssistantRig(t)
	ctx := context.Background()
	t.Run("data scope", func(t *testing.T) {
		r.t = t
		r.model.script(callTool("get_finding", map[string]any{"finding_id": r.findingIn}), func(context.Context) string {
			r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, r.users["member"].String())
			return callTool("get_finding", map[string]any{"finding_id": r.findingIn})
		})
		r.ask("member", r.start("member"), "q")
		p := r.model.prompts()
		if !strings.Contains(p[1], xoMarker) {
			t.Fatalf("the first call should read it: %.400s", p[1])
		}
		if second := p[2][strings.LastIndex(p[2], "\nResult: "):]; strings.Contains(second, xoMarker) || !strings.Contains(second, "not_found") {
			t.Fatalf("the second call still read it: %.400s", second)
		}
	})
	t.Run("permission", func(t *testing.T) {
		r.t = t
		r.model.script(callTool("list_assets", nil), func(context.Context) string {
			r.exec(`DELETE FROM role_permissions WHERE permission_id = 'findings:read'
				AND role_id IN (SELECT role_id FROM user_roles WHERE user_id = $1)`, r.users["member"].String())
			r.services.PermCache.Invalidate(ctx, r.tenantA.String(), r.users["member"].String())
			return callTool("list_findings", nil)
		})
		r.ask("member", r.start("member"), "q")
		p := r.model.prompts()
		if last := p[2][strings.LastIndex(p[2], "\nResult: "):]; !strings.Contains(last, "no such tool") && !strings.Contains(last, "permission_denied") {
			t.Fatalf("the call ran without its permission: %.400s", last)
		}
	})
	t.Run("signed out", func(t *testing.T) {
		r.t = t
		conv := r.start("narrow")
		r.model.script(func(context.Context) string {
			if err := r.services.SessionRevocations.MarkSessionRevoked(ctx, r.sessions["narrow"], time.Minute); err != nil {
				t.Error(err)
			}
			return callTool("list_assets", nil)
		}, answerWith("secret"))
		a, events := r.ask("narrow", conv, "q")
		if errorCode(events) != "session_ended" || a.Content != "" || len(r.model.prompts()) != 1 {
			t.Fatalf("code %q content %q calls %d", errorCode(events), a.Content, len(r.model.prompts()))
		}
	})
	t.Run("suspended", func(t *testing.T) {
		r.t = t
		conv := r.start("member")
		r.model.script(func(context.Context) string {
			r.exec(`UPDATE tenant_members SET status = 'suspended', suspended_at = now() WHERE user_id = $1`, r.users["member"].String())
			r.services.MembershipCache.Invalidate(ctx, r.tenantA.String(), r.users["member"].String())
			return callTool("list_assets", nil)
		}, answerWith("secret"))
		if a, events := r.ask("member", conv, "q"); errorCode(events) != "session_ended" || a.Content != "" {
			t.Fatalf("code %q content %q", errorCode(events), a.Content)
		}
	})
}

func TestAssistant_AnswerStreamsAndReopens(t *testing.T) {
	r := newAssistantRig(t)
	conv := r.start("member")
	pause := 700 * time.Millisecond
	r.model.script(callTool("list_findings", nil), func(context.Context) string {
		time.Sleep(pause)
		return answerWith("Look at [[finding:" + r.findingIn + "]] and [[finding:" + r.findingB + "]] [x](https://evil.example)")
	})
	a, events := r.ask("member", conv, "What is open?")
	if a.Status != "complete" || !a.AI || len(a.Citations) != 1 || a.Citations[0].Href != "/findings/"+r.findingIn ||
		!strings.Contains(a.Citations[0].Label, xoMarker) || strings.Contains(a.Content, "evil") {
		t.Fatalf("answer %+v", a)
	}
	var toolAt, answerAt time.Duration
	for _, e := range events {
		switch e.name {
		case "tool":
			toolAt = e.at
		case "answer":
			answerAt = e.at
		}
	}
	if answerAt-toolAt < pause/2 {
		t.Fatalf("the events arrived together (tool %v, answer %v): the API buffers the stream", toolAt, answerAt)
	}

	path := "/api/v1/assistant/conversations/" + conv
	open := func(who string) (int, string) { return r.call(r.tokens[who], http.MethodGet, path, nil) }
	if status, body := open("member"); status != http.StatusOK || !strings.Contains(body, r.findingIn) {
		t.Fatalf("reopen = %d %.400s", status, body)
	}
	// Private to the person: an administrator, another member and another
	// organization all get 404, for every route.
	for _, who := range []string{"admin", "narrow", "foreign"} {
		for _, c := range []struct{ method, path, body string }{
			{http.MethodGet, path, ""}, {http.MethodPost, path + "/cancel", "{}"}, {http.MethodDelete, path, ""},
			{http.MethodPost, path + "/messages", `{"question":"q"}`},
		} {
			if status, body := r.call(r.tokens[who], c.method, c.path, c.body); status != http.StatusNotFound || strings.Contains(body, xoMarker) {
				t.Errorf("%s %s as %s = %d", c.method, c.path, who, status)
			}
		}
	}
	// Out of scope now: the answer is hidden, the question stays.
	r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, r.users["member"].String())
	status, body := open("member")
	if status != http.StatusOK || strings.Contains(body, r.findingIn) || strings.Contains(body, xoMarker) ||
		!strings.Contains(body, `"hidden":true`) || !strings.Contains(body, "What is open?") {
		t.Fatalf("reopen without access = %d %.600s", status, body)
	}
	if status, _ := r.call(r.tokens["member"], http.MethodDelete, path, nil); status != http.StatusNoContent {
		t.Fatalf("delete = %d", status)
	}
	if status, _ := open("member"); status != http.StatusNotFound {
		t.Fatalf("open after delete = %d", status)
	}
}

func TestAssistant_CancelAndLimits(t *testing.T) {
	r := newAssistantRig(t)
	wait := func(ctx context.Context) string { <-ctx.Done(); return "" }
	lastStatus := func() (s string) {
		_ = r.db.QueryRowContext(context.Background(), `SELECT status FROM ai_assistant_messages WHERE user_id = $1 AND role = 'assistant' ORDER BY created_at DESC LIMIT 1`,
			r.users["admin"].String()).Scan(&s)
		return s
	}
	t.Run("closing the request", func(t *testing.T) {
		r.t = t
		conv := r.start("admin")
		r.model.script(wait)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		r.stream(ctx, "admin", conv, "q")
		for range 50 {
			if lastStatus() == "canceled" {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("status %q", lastStatus())
	})
	t.Run("from another tab, one answer at a time", func(t *testing.T) {
		r.t = t
		conv := r.start("admin")
		r.model.script(wait)
		done := make(chan []streamEvent, 1)
		go func() {
			_, ev := r.stream(context.Background(), "admin", conv, "q")
			done <- ev
		}()
		for len(r.model.prompts()) == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		if status, body := r.call(r.tokens["admin"], http.MethodPost, "/api/v1/assistant/conversations/"+conv+"/messages", `{"question":"again"}`); status != http.StatusConflict ||
			!strings.Contains(body, "ASSISTANT_ANSWER_RUNNING") {
			t.Errorf("a second question = %d %s", status, body)
		}
		if status, _ := r.call(r.tokens["admin"], http.MethodPost, "/api/v1/assistant/conversations/"+conv+"/cancel", "{}"); status != http.StatusNoContent {
			t.Errorf("cancel = %d", status)
		}
		select {
		case ev := <-done:
			if errorCode(ev) != "canceled" {
				t.Errorf("events %+v", ev)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the answer was not stopped")
		}
	})
	t.Run("question limit", func(t *testing.T) {
		r.t = t
		r.exec(`UPDATE tenant_ai_settings SET assistant = '{"enabled":true,"hourly_limit":1}' WHERE tenant_id = $1`, r.tenantA.String())
		r.model.script()
		r.ask("member", r.start("member"), "1")
		status, body := r.call(r.tokens["member"], http.MethodPost, "/api/v1/assistant/conversations/"+r.start("member")+"/messages", `{"question":"2"}`)
		if status != http.StatusTooManyRequests || !strings.Contains(body, "ASSISTANT_LIMIT_REACHED") {
			t.Fatalf("over the limit = %d %s", status, body)
		}
	})
	t.Run("not on the list of who can use AI", func(t *testing.T) {
		r.t = t
		for _, who := range []string{"admin", "member"} {
			conv := r.start(who)
			r.useAI(r.tenantA, r.userA, aiaccessdom.None, r.users[who])
			for _, path := range []string{"/api/v1/assistant/conversations/" + conv + "/messages", "/api/v1/assistant/conversations"} {
				if status, body := r.call(r.tokens[who], http.MethodPost, path, `{"question":"q"}`); status != http.StatusForbidden || !strings.Contains(body, "AI_ACCESS_REQUIRED") {
					t.Errorf("%s asks at %s = %d %s", who, path, status, body)
				}
			}
			for _, path := range []string{"/api/v1/assistant/status", "/api/v1/me/bootstrap"} {
				status, body := r.call(r.tokens[who], http.MethodGet, path, nil)
				if status != http.StatusOK || !strings.Contains(body, `"no_ai_access"`) || strings.Contains(body, "offer_setup") {
					t.Errorf("%s %s = %d %s", who, path, status, body)
				}
			}
			// What was written before stays readable.
			if status, body := r.call(r.tokens[who], http.MethodGet, "/api/v1/assistant/conversations/"+conv, nil); status != http.StatusOK {
				t.Errorf("%s reads an earlier conversation = %d %s", who, status, body)
			}
			r.useAI(r.tenantA, r.userA, aiaccessdom.Use, r.users[who])
		}
	})
	t.Run("turned off", func(t *testing.T) {
		r.t = t
		conv := r.start("admin")
		r.exec(`UPDATE tenant_ai_settings SET assistant = '{}' WHERE tenant_id = $1`, r.tenantA.String())
		if status, body := r.call(r.tokens["admin"], http.MethodPost, "/api/v1/assistant/conversations/"+conv+"/messages", `{"question":"q"}`); status != http.StatusForbidden {
			t.Fatalf("ask while off = %d %s", status, body)
		}
		if status, body := r.call(r.tokens["admin"], http.MethodGet, "/api/v1/assistant/status", nil); status != http.StatusOK || !strings.Contains(body, `"assistant_off"`) || !strings.Contains(body, `"can_configure":true`) || !strings.Contains(body, `"offer_setup":true`) {
			t.Fatalf("status = %d %s", status, body)
		}
		if status, body := r.call(r.tokens["member"], http.MethodGet, "/api/v1/assistant/status", nil); status != http.StatusOK || strings.Contains(body, "offer_setup") {
			t.Fatalf("setting up is offered to a member: %d %s", status, body)
		}
		r.exec(`UPDATE tenant_ai_settings SET assistant = '{"enabled":false,"updated_at":"2027-01-01T00:00:00Z"}' WHERE tenant_id = $1`, r.tenantA.String())
		if status, body := r.call(r.tokens["admin"], http.MethodGet, "/api/v1/assistant/status", nil); status != http.StatusOK || strings.Contains(body, "offer_setup") {
			t.Fatalf("setting up is offered after an administrator chose off: %d %s", status, body)
		}
	})
}

// A campaign whose lead turned AI off, or above the organization's TLP limit,
// never reaches the model, for a member of that campaign too.
func TestAssistant_RestrictedCampaignsAreNeverSent(t *testing.T) {
	r := newAssistantRig(t)
	campaign := func(col, value string) string {
		id, name, finding := r.uid(), xoName("campaign"), r.uid()
		r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, `+col+`) VALUES ($1, $2, $3, $4)`, id, r.tenantA.String(), name, value)
		r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'lead')`,
			r.tenantA.String(), id, r.userA.String())
		r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, 'pentest', 'manual', $4, 'critical', 'confirmed', $1::text, $5)`,
			finding, r.tenantA.String(), r.assetIn, xoName("pentest"), id)
		return finding
	}
	open := campaign("tlp", "amber")
	for name, hidden := range map[string]string{"AI off": campaign("ai_assistants_disabled", "true"), "TLP red": campaign("tlp", "red")} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			r.model.script(callTool("list_findings", map[string]any{"limit": 100}), callTool("get_finding", map[string]any{"finding_id": hidden}))
			a, _ := r.ask("admin", r.start("admin"), "q")
			if a.Steps[0].List != "" {
				t.Errorf("a link to a list that shows more than was counted: %s", a.Steps[0].List)
			}
			p := r.model.prompts()
			if len(p) < 3 {
				t.Fatalf("%d model calls", len(p))
			}
			if !strings.Contains(p[1], open) {
				t.Error("control: a campaign AI may read is missing")
			}
			if strings.Contains(p[1], hidden) {
				t.Error("the list sent a restricted finding")
			}
			if last := p[2][strings.LastIndex(p[2], "\nResult: "):]; strings.Contains(last, xoMarker) || !strings.Contains(last, "campaign_restricted") {
				t.Errorf("read by id: %.300s", last)
			}
		})
	}
}

// The audit trail names the person, the tools and the outcome, never the
// question, the answer or what was read.
func TestAssistant_AuditHoldsNoContent(t *testing.T) {
	r := newAssistantRig(t)
	r.model.script(callTool("search_assets", map[string]any{"query": "search-text-7431"}), callTool("list_findings", nil), answerWith("answer-text-7431"))
	r.ask("member", r.start("member"), "question-text-7431")
	rows, err := r.db.QueryContext(context.Background(), `SELECT action, l::text FROM audit_logs l WHERE tenant_id = $1 AND actor_id = $2 AND action LIKE 'assistant.%'`,
		r.tenantA.String(), r.users["member"].String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]int{}
	for rows.Next() {
		var action, row string
		if err := rows.Scan(&action, &row); err != nil {
			t.Fatal(err)
		}
		seen[action]++
		if strings.Contains(row, "text-7431") || strings.Contains(row, xoMarker) {
			t.Errorf("%s holds content: %s", action, row)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seen["assistant.question_asked"] != 1 || seen["assistant.tool_called"] != 2 {
		t.Fatalf("audit rows %v", seen)
	}
	var writer, connection string
	if err := r.db.QueryRowContext(context.Background(), `SELECT metadata->>'agent', metadata->>'connection' FROM audit_logs
		WHERE tenant_id = $1 AND actor_id = $2 AND action = 'assistant.question_asked'`, r.tenantA.String(), r.users["member"].String()).Scan(&writer, &connection); err != nil {
		t.Fatal(err)
	}
	if writer != "assistant" || connection != "own" {
		t.Errorf("the entry names %q on connection %q", writer, connection)
	}
}

// R18: the assistant lists and counts what the Findings page opens on: open
// findings without compliance checks and informational ones, and it says how
// many it left out. Asking for them shows them. A finding outside the person's
// data scope is never counted, not even as left out.
func TestAssistant_FindingsFollowTheListDefault(t *testing.T) {
	r := newAssistantRig(t)
	seed := func(asset, severity, practice string) string {
		id := r.uid()
		r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, practice)
			VALUES ($1::uuid, $2, $3, 'sast', 'xo-tool', $4, $5, $1::text, 'confirmed', $6)`, id, r.tenantA.String(), asset, xoName("finding"), severity, practice)
		return id
	}
	info, compliance := seed(r.assetIn, "info", "infra"), seed(r.assetIn, "medium", "compliance")
	seed(r.assetOut, "info", "infra")
	seed(r.assetOut, "medium", "compliance")
	result := func(tool string, args map[string]any) (string, assistantAnswer) {
		t.Helper()
		r.model.script(callTool(tool, args), answerWith("ok"))
		a, _ := r.ask("member", r.start("member"), "q")
		p := r.model.prompts()
		return p[1][strings.LastIndex(p[1], "\nResult: "):], a
	}

	list, a := result("list_findings", nil)
	if !strings.Contains(list, r.findingIn) || strings.Contains(list, info) || strings.Contains(list, compliance) {
		t.Errorf("the default list: %.600s", list)
	}
	if !strings.Contains(list, `"left_out":{"closed":0,"compliance_checks":1,"informational":1}`) || !a.LeftOut {
		t.Errorf("left out (flag %v): %.600s", a.LeftOut, list)
	}
	stats, a := result("finding_stats", nil)
	if !strings.Contains(stats, `"open":1`) || !strings.Contains(stats, `"left_out":{"compliance_checks":1,"informational":1}`) || !a.LeftOut {
		t.Errorf("counts (flag %v): %.600s", a.LeftOut, stats)
	}
	if out, a := result("list_findings", map[string]any{"severity": "info"}); !strings.Contains(out, info) || a.LeftOut {
		t.Errorf("asked for informational (flag %v): %.600s", a.LeftOut, out)
	}
	if out, a := result("list_findings", map[string]any{"practice": "compliance"}); !strings.Contains(out, compliance) || a.LeftOut {
		t.Errorf("asked for compliance (flag %v): %.600s", a.LeftOut, out)
	}
	r.exec(`UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, r.findingIn)
	if out, _ := result("list_findings", nil); strings.Contains(out, r.findingIn) || !strings.Contains(out, `"closed":1`) {
		t.Errorf("a resolved finding is in the default list, or not counted: %.600s", out)
	}
	// Closed findings never were in the list: they alone are no reason for the
	// note under the answer.
	if out, a := result("list_findings", map[string]any{"severity": "high"}); !strings.Contains(out, `"closed":1`) || a.LeftOut {
		t.Errorf("only closed ones left out (flag %v): %.600s", a.LeftOut, out)
	}
	if out, _ := result("list_findings", map[string]any{"state": "all"}); !strings.Contains(out, r.findingIn) {
		t.Errorf("state all lost the resolved finding: %.600s", out)
	}
}

// R12: a dropped connection leaves a conversation the person can reopen: the
// question, a stopped answer, and room for the next question.
func TestAssistant_ReopenAfterADroppedConnection(t *testing.T) {
	r := newAssistantRig(t)
	conv := r.start("member")
	r.model.script(callTool("list_findings", nil), func(ctx context.Context) string { <-ctx.Done(); return "" })
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	r.stream(ctx, "member", conv, "What is open?")
	var body string
	for range 50 {
		if _, body = r.call(r.tokens["member"], http.MethodGet, "/api/v1/assistant/conversations/"+conv, nil); strings.Contains(body, `"status":"canceled"`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(body, "What is open?") || !strings.Contains(body, `"status":"canceled"`) {
		t.Fatalf("reopened: %.600s", body)
	}
	r.model.script(answerWith("ok"))
	// The stopped answer is stored a moment before its run lets go.
	var status int
	for range 30 {
		var events []streamEvent
		if status, events = r.stream(context.Background(), "member", conv, "again"); status == http.StatusOK {
			if !strings.Contains(fmt.Sprint(events), `"status":"complete"`) {
				t.Errorf("the next question: %+v", events)
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if status != http.StatusOK {
		t.Fatalf("asking again answers %d", status)
	}
}
