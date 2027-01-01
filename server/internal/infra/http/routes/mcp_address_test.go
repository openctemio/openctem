package routes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	orgA = "0f8b7c1a-2d3e-4f50-9a6b-7c8d9e0f1a2b"
	orgB = "5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f"
)

// keyOfA knows one key, of organization A.
type keyOfA struct{}

var (
	idOfKeyA    = shared.NewID()
	ownerOfKeyA = shared.NewID()
)

func (keyOfA) AuthenticateWithPermissions(_ context.Context, raw, _ string) (*apikeydom.APIKey, []string, error) {
	if raw != "oct_a" {
		return nil, nil, errors.New("unknown key")
	}
	k := apikeydom.NewAPIKey(idOfKeyA, shared.MustIDFromString(orgA), "a", "hash", "oct_a")
	k.SetUserID(&ownerOfKeyA)
	return k, []string{"findings:read"}, nil
}

func newMCPAddressMux(t *testing.T, audit ...*auditapp.AuditService) http.Handler {
	t.Helper()
	e, err := mcpoauth.NewEndpoints("https://openctem.example")
	if err != nil {
		t.Fatal(err)
	}
	log := logger.NewNop()
	router := infrahttp.NewChiRouter()
	d := &MCPDiscovery{Endpoints: e, Metadata: handler.NewMCPResourceMetadataHandler(e)}
	mcp := handler.NewMCPHandler(nil, nil, nil, nil, nil, nil, nil, log)
	for _, a := range audit {
		mcp.SetAuditService(a)
	}
	letEverybodyUseAI(t)
	registerMCPRoutes(router, mcp, nil, middleware.NewAPIKeyAuth(keyOfA{}, log).Handler, d)
	return router.(interface{ Handler() http.Handler }).Handler()
}

func callMCP(mux http.Handler, path, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// Discovery and the refusal name the address that was called, and say the same
// for every well-formed id: nothing tells whether such an organization exists
// (the metadata handler and the refusal have no store to ask).
func TestMCPOwnAddressDiscovery(t *testing.T) {
	mux := newMCPAddressMux(t)
	seen := map[string][2]string{}
	for _, org := range []string{orgA, orgB} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/.well-known/oauth-protected-resource/api/v1/mcp/o/"+org, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"resource":"https://openctem.example/api/v1/mcp/o/`+org+`"`) {
			t.Fatalf("metadata of %s: %d %s", org, rec.Code, rec.Body.String())
		}
		refused := callMCP(mux, "/api/v1/mcp/o/"+org, "")
		ch := refused.Header().Get("WWW-Authenticate")
		if refused.Code != http.StatusUnauthorized ||
			!strings.Contains(ch, `resource_metadata="https://openctem.example/.well-known/oauth-protected-resource/api/v1/mcp/o/`+org+`"`) {
			t.Fatalf("refusal at %s: %d %q", org, refused.Code, ch)
		}
		seen[org] = [2]string{strings.ReplaceAll(rec.Body.String(), org, "X"), strings.ReplaceAll(ch+refused.Body.String(), org, "X")}
	}
	if seen[orgA] != seen[orgB] {
		t.Errorf("two addresses answer differently: %v / %v", seen[orgA], seen[orgB])
	}
	for _, bad := range []string{strings.ToUpper(orgA), "nova-pay", "0f8b7c1a"} {
		if rec := callMCP(mux, "/api/v1/mcp/o/"+bad, "oct_a"); rec.Code != http.StatusNotFound {
			t.Errorf("address %q: %d", bad, rec.Code)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/.well-known/oauth-protected-resource/api/v1/mcp/o/"+bad, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("metadata %q: %d", bad, rec.Code)
		}
	}
}

// An API key works at its organization's address and at the shared one, and at
// no other organization's: there it is refused like an unknown key.
func TestMCPAPIKeyAtOwnAddress(t *testing.T) {
	mux := newMCPAddressMux(t)
	for _, path := range []string{"/api/v1/mcp", "/api/v1/mcp/o/" + orgA} {
		if rec := callMCP(mux, path, "oct_a"); rec.Code != http.StatusOK {
			t.Errorf("A's key at %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	wrong, unknown := callMCP(mux, "/api/v1/mcp/o/"+orgB, "oct_a"), callMCP(mux, "/api/v1/mcp/o/"+orgB, "oct_nope")
	if wrong.Code != http.StatusUnauthorized || unknown.Code != http.StatusUnauthorized ||
		wrong.Body.String() != unknown.Body.String() || wrong.Header().Get("WWW-Authenticate") != unknown.Header().Get("WWW-Authenticate") {
		t.Errorf("A's key at B's address: %d %s; unknown key: %d %s", wrong.Code, wrong.Body.String(), unknown.Code, unknown.Body.String())
	}
}

// The step-up challenge names the address called and every scope to ask for,
// those the connection has and the one it lacks; and even a token check that
// answered for another organization does not get past the address.
func TestMCPOwnAddressScopeChallenge(t *testing.T) {
	mux := newMCPOAuthMux(t, &mcpoauthapp.Principal{
		GrantID: "g1", TenantID: orgA, UserID: shared.NewID().String(),
		Scopes: []mcpoauth.Scope{mcpoauth.ScopeAssetsRead}, Permissions: []string{"assets:read"},
		Held: []string{"assets:read", "findings:read"},
	})
	at := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path,
			strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`))
		req.Header.Set("Authorization", "Bearer octm_at_good")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	call := func(org string) *httptest.ResponseRecorder { return at("/api/v1/mcp/o/" + org) }
	// The shared address is another connection: being told there first does not
	// keep the own address from telling.
	for _, path := range []string{"/api/v1/mcp", "/api/v1/mcp/o/" + orgA} {
		rec := at(path)
		want := `Bearer error="insufficient_scope", scope="mcp:assets.read mcp:findings.read", ` +
			`resource_metadata="https://openctem.example/.well-known/oauth-protected-resource` + path + `"`
		if ch := rec.Header().Get("WWW-Authenticate"); rec.Code != http.StatusForbidden || !strings.HasPrefix(ch, want) {
			t.Fatalf("%s: status %d, challenge %q, want %q", path, rec.Code, ch, want)
		}
		if rec := at(path); rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s: told twice", path)
		}
	}
	if rec := call(orgB); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a token of A got past B's address: %d %s", rec.Code, rec.Body.String())
	}
}

// refusedKeys keeps what the MCP handler writes to the audit log.
type refusedKeys struct {
	auditdom.Repository
	logs []*auditdom.AuditLog
}

func (r *refusedKeys) Create(_ context.Context, l *auditdom.AuditLog) error {
	r.logs = append(r.logs, l)
	return nil
}

func (r *refusedKeys) LatestChainHash(context.Context, shared.ID) (string, error) { return "", nil }

func (r *refusedKeys) AppendChainEntry(context.Context, auditdom.ChainEntry) error { return nil }

// A key tried at another organization's address is written down once, in the
// key's own organization; the answer stays that of an unknown key.
func TestMCPAPIKeyAtAnotherAddressIsRecorded(t *testing.T) {
	seen := &refusedKeys{}
	mux := newMCPAddressMux(t, auditapp.NewAuditService(seen, logger.NewNop()))
	for range 3 {
		if rec := callMCP(mux, "/api/v1/mcp/o/"+orgB, "oct_a"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", rec.Code)
		}
	}
	callMCP(mux, "/api/v1/mcp/o/"+orgB, "oct_nope")
	callMCP(mux, "/api/v1/mcp/o/"+orgA, "oct_a")
	if len(seen.logs) != 1 {
		t.Fatalf("%d audit entries, want 1", len(seen.logs))
	}
	l := seen.logs[0]
	if l.TenantID() == nil || l.TenantID().String() != orgA || l.Result() != auditdom.ResultDenied ||
		l.Action() != "mcp.key_refused" || l.ResourceType() != auditdom.ResourceTypeAPIKey {
		t.Errorf("entry: tenant %v, %s %s on %s", l.TenantID(), l.Action(), l.Result(), l.ResourceType())
	}
	// Nothing about the other organization.
	if all := fmt.Sprintf("%s %v", l.Message(), l.Metadata()); strings.Contains(all, orgB) {
		t.Errorf("the entry names the other organization: %s", all)
	}
}
