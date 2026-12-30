package routes

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type savedPolicy struct{ svc *tenant.TenantService }

func (s savedPolicy) MCPPolicy(ctx context.Context, tenantID shared.ID) (tenantdom.MCPSettings, error) {
	p, err := s.svc.GetMCPSettings(ctx, tenantID.String())
	if err != nil {
		return tenantdom.MCPSettings{}, err
	}
	return *p, nil
}

type everyPermission struct{}

func (everyPermission) HeldPermissions(context.Context, shared.ID, shared.ID) (bool, []string, error) {
	return true, nil, nil
}

type oneDocument struct{ c mcpoauth.Client }

func (d oneDocument) Fetch(context.Context, string) (*mcpoauth.Client, error) {
	c := d.c
	return &c, nil
}

// The owner stops "mcp:work", and the wider scope that contains it, on the
// settings route: the policy is saved and read back without them, an
// application that asks for "mcp:work" does not get it, and a connection that
// has it can no longer use it.
func TestMCPPolicyWithoutEverydayWork_Routes_DB(t *testing.T) {
	var tenants *tenant.TenantService
	var database *postgres.DB
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		database = db
		tenants = tenant.NewTenantService(postgres.NewTenantRepository(db), log,
			tenant.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		hs.MCPSettings = handler.NewMCPSettingsHandler(tenants, nil, log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org := h.tenant()
	owner := h.member(org, "owner")

	const issuer, redirect, verifier = "https://openctem.example", "https://assistant.example/cb", "verifier-0123456789-0123456789-0123456789-01"
	clientID := "https://assistant.example/" + shared.NewID().String() + ".json"
	endpoints, err := mcpoauth.NewEndpoints(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repo := postgres.NewMCPOAuthRepository(database)
	svc, err := mcpoauthapp.NewService(mcpoauthapp.Config{
		Repository: repo, Connections: repo, Clients: repo, Endpoints: endpoints, Pepper: "route-test-pepper",
		Fetcher: oneDocument{mcpoauth.Client{ClientID: clientID, Kind: mcpoauth.ClientKindMetadataDocument,
			Name: "Desk Assistant", RedirectURIs: []string{redirect}}},
		Members:     apikey.NewMembershipChecker(postgres.NewTenantRepository(database), postgres.NewUserRepository(database), nil),
		Permissions: everyPermission{}, Policies: savedPolicy{tenants},
		TrustedClientHosts: []string{"assistant.example"}, Logger: logger.NewNop(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM mcp_oauth_grants WHERE tenant_id = $1`, org)
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM mcp_oauth_clients WHERE client_id = $1`, clientID)
	})
	sum := sha256.Sum256([]byte(verifier))
	connect := func(scope string) *mcpoauthapp.TokenResponse {
		t.Helper()
		id, aerr := svc.StartAuthorization(t.Context(), url.Values{
			"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect}, "state": {"s"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
			"resource": {endpoints.Resource}, "scope": {scope},
		})
		if aerr != nil {
			t.Fatal(aerr)
		}
		to, err := svc.Approve(t.Context(), id, shared.MustIDFromString(owner.id), shared.MustIDFromString(org), mcpoauthapp.Actor{})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(to)
		if err != nil {
			t.Fatal(err)
		}
		tok, oerr := svc.Token(t.Context(), url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")},
			"code_verifier": {verifier}, "client_id": {clientID}, "redirect_uri": {redirect}, "resource": {endpoints.Resource}}, "", mcpoauthapp.Actor{})
		if oerr != nil {
			t.Fatal(oerr)
		}
		return tok
	}
	principal := func(tok *mcpoauthapp.TokenResponse) *mcpoauthapp.Principal {
		t.Helper()
		p, err := svc.AuthenticateAccessToken(t.Context(), tok.AccessToken, "198.51.100.1", mcpoauthapp.DPoPRequest{Scheme: "Bearer", Method: "POST"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	alone := connect("mcp:findings.read mcp:work")
	withComment := connect("mcp:findings.comment mcp:work")
	if p := principal(alone); !p.RunsAtOnce || !slices.Contains(p.Permissions, "findings:comment") {
		t.Fatalf("before: %v %v", p.RunsAtOnce, p.Permissions)
	}

	var want []string
	for _, sc := range mcpoauth.AllScopes() {
		if !mcpoauth.Contains(sc, mcpoauth.ScopeWork) {
			want = append(want, string(sc))
		}
	}
	save := func(want []string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"enabled": true, "api_keys_allowed": true, "scopes": want})
		if err != nil {
			t.Fatal(err)
		}
		const settings = "/api/v1/mcp-access/settings"
		h.expect(owner, http.MethodPut, settings, string(body), http.StatusOK)
		var read struct {
			Scopes []string `json:"scopes"`
		}
		if err := json.Unmarshal([]byte(h.expect(owner, http.MethodGet, settings, "", http.StatusOK)), &read); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(read.Scopes, want) {
			t.Errorf("read back %v, want %v", read.Scopes, want)
		}
	}
	save(want)

	if tok := connect("mcp:findings.read mcp:work"); strings.Contains(tok.Scope+" ", "mcp:work ") {
		t.Errorf("a new connection got %q", tok.Scope)
	}
	if p := principal(alone); slices.Contains(p.Permissions, "findings:comment") {
		t.Errorf("the connection still comments: %v", p.Permissions)
	}
	if p := principal(withComment); p.RunsAtOnce {
		t.Error("the connection still comments without asking")
	}

	// Only "mcp:work" taken off, with "mcp:write" left on the list: the wider
	// scope still allows everyday work. The connection comments again, and asks
	// first, because the list does not name "mcp:work" itself.
	want = nil
	for _, sc := range mcpoauth.AllScopes() {
		if sc != mcpoauth.ScopeWork {
			want = append(want, string(sc))
		}
	}
	save(want)
	if tok := connect("mcp:findings.read mcp:work"); !strings.Contains(tok.Scope+" ", "mcp:work ") {
		t.Errorf("under mcp:write a new connection got %q", tok.Scope)
	}
	if p := principal(withComment); p.RunsAtOnce || !slices.Contains(p.Permissions, "findings:comment") {
		t.Errorf("under mcp:write: at once %v, %v", p.RunsAtOnce, p.Permissions)
	}
}
