package handler

// The assistant's registry view acts with exactly the asking person's
// permissions (docs/architecture/ai-assistant.md): only the person's own
// session may call it, only read tools are in it, the permission is checked
// on the context of each call, the tenant is the session's, and the
// administrator bypass is the session's own, never a delegated credential's.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	stTenant = "11111111-1111-1111-1111-111111111111"
	stUser   = "22222222-2222-2222-2222-222222222222"
)

// stRecorder records what an executor saw.
type stRecorder struct {
	tenant string
	user   string
	admin  bool
	calls  int
}

func newSessionToolsHandler(rec *stRecorder) *MCPHandler {
	read := func(ctx context.Context, tenantID string, _ json.RawMessage) (any, error) {
		rec.calls++
		rec.tenant, rec.user, rec.admin = tenantID, actingUser(ctx), callerIsAdmin(ctx)
		return map[string]any{"ok": true, "title": "text\u202ewith a hidden control"}, nil
	}
	return &MCPHandler{
		logger: logger.NewNop(),
		tools: []mcpTool{
			{Name: "finding_stats", RequiredPerm: "findings:read", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`), call: read},
			// A read tool nobody classed for the assistant stays out of it.
			{Name: "unclassed", RequiredPerm: "findings:read", call: read},
			{Name: "write_it", RequiredPerm: "findings:read", Write: true, call: read},
			{Name: "propose_it", RequiredPerm: "findings:read", Propose: true, call: read},
		},
	}
}

func sessionCtx(admin bool, perms ...string) context.Context {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, stTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, stUser)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderLocal)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, admin)
	return context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
}

func TestSessionTools_ReadToolAsThePerson(t *testing.T) {
	rec := &stRecorder{}
	h := newSessionToolsHandler(rec)
	tools := h.SessionTools(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil))

	res := tools.Call(sessionCtx(false, "findings:read"), "finding_stats", nil)
	if res.Failed() {
		t.Fatalf("read refused: %+v", res)
	}
	if rec.tenant != stTenant || rec.user != stUser || rec.admin {
		t.Fatalf("executor saw tenant=%q user=%q admin=%v", rec.tenant, rec.user, rec.admin)
	}
	if strings.Contains(res.Text, "\u202e") {
		t.Fatalf("result not guarded: %q", res.Text)
	}

	// An administrator's session passes the bypass its REST request has.
	if res := tools.Call(sessionCtx(true), "finding_stats", nil); res.Failed() || !rec.admin {
		t.Fatalf("admin session: %+v admin=%v", res, rec.admin)
	}
}

func TestSessionTools_OnlyReadTools(t *testing.T) {
	rec := &stRecorder{}
	h := newSessionToolsHandler(rec)
	tools := h.SessionTools(nil)
	ctx := sessionCtx(true)

	for _, name := range []string{"write_it", "propose_it", "unclassed", "no_such_tool"} {
		if res := tools.Call(ctx, name, nil); res.ErrorCode != SessionToolUnknown {
			t.Fatalf("%s: want %s, got %+v", name, SessionToolUnknown, res)
		}
	}
	if rec.calls != 0 {
		t.Fatalf("a refused tool ran %d times", rec.calls)
	}
	list := tools.List(ctx)
	if len(list) != 1 || list[0].Name != "finding_stats" {
		t.Fatalf("listed %+v, want finding_stats only", list)
	}
}

func TestSessionTools_AToolCannotWriteToTheDatabase(t *testing.T) {
	h := newSessionToolsHandler(&stRecorder{})
	var write error
	for i := range h.tools {
		h.tools[i].call = func(ctx context.Context, _ string, _ json.RawMessage) (any, error) {
			write = aianalysis.RefuseAssist(ctx) // what postgres.DB asks before every write
			return map[string]any{"ok": true}, nil
		}
	}
	ctx := sessionCtx(false, "findings:read")
	if res := h.SessionTools(nil).Call(ctx, "finding_stats", nil); res.Failed() {
		t.Fatalf("the read itself: %+v", res)
	}
	if !errors.Is(write, aianalysis.ErrAssistReadOnly) {
		t.Fatalf("a write inside a tool call: %v", write)
	}
	// The request itself still writes: the conversation, the usage, the audit.
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		t.Fatalf("the person's own request became read-only: %v", err)
	}
}

func TestSessionTools_PermissionCheckedOnEachCall(t *testing.T) {
	rec := &stRecorder{}
	tools := newSessionToolsHandler(rec).SessionTools(nil)

	if res := tools.Call(sessionCtx(false, "findings:read"), "finding_stats", nil); res.Failed() {
		t.Fatalf("first call refused: %+v", res)
	}
	// The permission is revoked between two calls of one conversation: the
	// context of the next call carries the refreshed set.
	res := tools.Call(sessionCtx(false), "finding_stats", nil)
	if res.ErrorCode != mcpErrPermissionDenied {
		t.Fatalf("revoked permission: want %s, got %+v", mcpErrPermissionDenied, res)
	}
	if rec.calls != 1 {
		t.Fatalf("executor ran %d times, want 1", rec.calls)
	}
	if got := tools.List(sessionCtx(false)); len(got) != 0 {
		t.Fatalf("a tool without its permission is listed: %+v", got)
	}
}

func TestSessionTools_RefusesDelegatedCredentials(t *testing.T) {
	rec := &stRecorder{}
	tools := newSessionToolsHandler(rec).SessionTools(nil)
	for _, provider := range []string{middleware.AuthProviderAPIKey, middleware.AuthProviderMCPOAuth} {
		ctx := context.WithValue(sessionCtx(true, "findings:read"), middleware.AuthProviderKey, provider)
		if res := tools.Call(ctx, "finding_stats", nil); res.ErrorCode != SessionToolNotSession {
			t.Fatalf("%s: want %s, got %+v", provider, SessionToolNotSession, res)
		}
		if len(tools.List(ctx)) != 0 {
			t.Fatalf("%s: tools listed for a delegated credential", provider)
		}
	}
	// No user or no tenant: refused.
	noUser := context.WithValue(sessionCtx(true), middleware.UserIDKey, "")
	noTenant := context.WithValue(sessionCtx(true), middleware.TenantIDKey, "")
	for _, ctx := range []context.Context{noUser, noTenant} {
		if res := tools.Call(ctx, "finding_stats", nil); res.ErrorCode != SessionToolNotSession {
			t.Fatalf("want %s, got %+v", SessionToolNotSession, res)
		}
	}
	if rec.calls != 0 {
		t.Fatalf("executor ran %d times", rec.calls)
	}
}

// A delegated credential never gets the administrator bypass, even if the
// context claims it: the MCP path keeps "never admin" whatever happens.
func TestCallerIsAdmin_NeverForDelegatedCredentials(t *testing.T) {
	for _, provider := range []string{middleware.AuthProviderAPIKey, middleware.AuthProviderMCPOAuth} {
		ctx := context.WithValue(sessionCtx(true), middleware.AuthProviderKey, provider)
		if callerIsAdmin(ctx) {
			t.Fatalf("%s: delegated credential got the admin bypass", provider)
		}
	}
	keyCtx := context.WithValue(sessionCtx(true), middleware.APIKeyIDKey, "key-1")
	if callerIsAdmin(keyCtx) {
		t.Fatal("an oct_ key context got the admin bypass")
	}
	if !callerIsAdmin(sessionCtx(true)) || callerIsAdmin(sessionCtx(false)) {
		t.Fatal("a session's bypass must be its own IsAdmin")
	}
}

// The MCP endpoint keeps refusing an administrator-flagged key context the
// bypass: the executor sees admin=false.
func TestMCPToolCall_KeyNeverAdmin(t *testing.T) {
	rec := &stRecorder{}
	h := newSessionToolsHandler(rec)
	ctx := context.WithValue(sessionCtx(true, "findings:read"), middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"finding_stats","arguments":{}}}`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", strings.NewReader(body)))
	if rec.calls != 1 || rec.admin {
		t.Fatalf("calls=%d admin=%v body=%s", rec.calls, rec.admin, w.Body.String())
	}
}

// Every read tool of the registry is classed for the assistant, and no class
// is left for a tool that is gone: adding a tool means deciding what of the
// organization's data it may send to an AI provider.
func TestSessionTools_EveryReadToolIsClassed(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	names := map[string]bool{"check_scope": true} // registered with the scope service
	for _, tool := range append(h.tools, assistantRESTTools(nil)...) {
		if tool.Write || tool.Propose {
			if _, ok := sessionToolClasses[tool.Name]; ok {
				t.Errorf("%s changes data and must not be classed", tool.Name)
			}
			continue
		}
		if isFinderTool(tool.Name) {
			continue // its answers are tools, and a runner's are the named tool's
		}
		names[tool.Name] = true
		if !tool.class().Valid() {
			t.Errorf("read tool %s has no data class (mcpTool.Class)", tool.Name)
		}
		if strings.Contains(string(tool.InputSchema), "tenant") {
			t.Errorf("%s takes a tenant", tool.Name)
		}
	}
	for name := range sessionToolClasses {
		if !names[name] {
			t.Errorf("class for unknown tool %s", name)
		}
	}
}

// R26: every read tool's permission has a name the model can say, and the closed
// areas follow the permissions of the moment.
func TestSessionTools_ClosedAreas(t *testing.T) {
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{}).SessionTools(nil)
	h.extra = assistantRESTTools(nil)
	all := map[string]bool{}
	h.each(func(tool *mcpTool) bool {
		if sessionReadTool(tool) && tool.RequiredPerm != "" {
			all[tool.RequiredPerm] = true
			if areaNames[tool.RequiredPerm] == "" {
				t.Errorf("%s needs %s, which has no name in areaNames", tool.Name, tool.RequiredPerm)
			}
		}
		return true
	})
	closed := func(perms ...string) map[string]bool {
		out := map[string]bool{}
		for _, a := range h.Closed(sessionCtx(false, perms...)) {
			if out[a.Needs] || len(a.Tools) == 0 {
				t.Errorf("area %+v", a)
			}
			out[a.Needs] = true
		}
		return out
	}
	if got := closed(); len(got) != len(all) {
		t.Errorf("without any permission %d areas are closed, want %d", len(got), len(all))
	}
	if got := closed("findings:read"); got["findings:read"] || !got["scans:read"] {
		t.Errorf("closed: %v", got)
	}
	if got := h.Closed(sessionCtx(true)); len(got) != 0 {
		t.Errorf("closed to an administrator: %+v", got)
	}
}
