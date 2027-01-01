package server

// A false-positive or accepted-risk request filed through a connected AI
// application is the request the web files for the same person: the same
// people may file it, on the same findings, and it waits for somebody else.
// Real router, OAuth tokens, services and database
// (docs/specs/mcp-connected-work.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jwt"
)

// newMCPRequestRig is newMCPPermRig with a public address, which connections
// are bound to.
func newMCPRequestRig(t *testing.T) *mcpPermRig {
	t.Setenv("APP_URL", "http://localhost:3000")
	r := newMCPPermRig(t)
	wireStepUpGate(&r.handlers, r.services, routes.NewStepUpPolicyProvider(postgres.NewTenantRepository(&postgres.DB{DB: r.db})))
	return r
}

type mcpPerson struct {
	id       shared.ID
	web, app string // a session token and an MCP access token
}

// person adds a member with a built-in role who may see assetIn, with a web
// session and a connected application holding scopes.
func (r *mcpPermRig) person(tenant shared.ID, slug, roleSlug string, scopes ...mcpoauth.Scope) mcpPerson {
	r.t.Helper()
	p := mcpPerson{id: shared.NewID()}
	r.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'p')`, p.id.String(), p.id.String()+"@xo.test")
	r.t.Cleanup(func() {
		_, _ = r.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, p.id.String())
	})
	r.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, p.id.String(), tenant.String(), roleSlug)
	i := slices.IndexFunc(permission.SystemRoles(), func(s permission.SystemRole) bool { return s.Slug == roleSlug })
	if i < 0 {
		r.t.Fatalf("no built-in role %q", roleSlug)
	}
	r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		p.id.String(), tenant.String(), permission.SystemRoles()[i].ID)
	if tenant == r.tenantA {
		r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			p.id.String(), tenant.String(), r.assetIn)
	}
	tok, err := r.gen.GenerateTenantScopedAccessToken(p.id.String(), p.id.String()+"@xo.test", "p", r.seedSession(p.id),
		jwt.TenantMembership{TenantID: tenant.String(), TenantSlug: slug, Role: roleSlug}, roleSlug == "admin", 0, "password")
	if err != nil {
		r.t.Fatal(err)
	}
	p.web = tok.AccessToken
	p.app = r.connect(tenant, p.id, scopes...)
	return p
}

// connect stores an approved connection of somebody who can use AI and returns
// its access token.
func (r *mcpPermRig) connect(tenant, user shared.ID, scopes ...mcpoauth.Scope) string {
	r.t.Helper()
	admin := r.userA
	if tenant == r.tenantB {
		admin = r.userB
	}
	r.useAI(tenant, admin, aiaccessdom.Use, user)
	raw := mcpoauth.AccessTokenPrefix + strings.ReplaceAll(r.uid()+r.uid(), "-", "")
	names := make([]string, len(scopes))
	for i, sc := range scopes {
		names[i] = string(sc)
	}
	e, err := mcpoauth.NewEndpoints(r.cfg.App.URL)
	if err != nil {
		r.t.Fatal(err)
	}
	client, grant := r.uid(), r.uid()
	r.exec(`INSERT INTO mcp_oauth_clients (id, client_id, kind, tenant_id, name, redirect_uris)
		VALUES ($1::uuid, $1::text, 'organization', $2, 'xo client', '{http://127.0.0.1/cb}')`, client, tenant.String())
	r.exec(`INSERT INTO mcp_oauth_grants (id, tenant_id, user_id, client_ref, resource, scopes, expires_at, approved_at)
		VALUES ($1, $2, $3, $4, $5, $6, now() + interval '1 day', now())`,
		grant, tenant.String(), user.String(), client, e.Resource, pq.Array(names))
	r.exec(`INSERT INTO mcp_oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES ($1, $2, 'access', now() + interval '1 hour')`,
		crypto.HashTokenPeppered(raw, r.cfg.Encryption.Key), grant)
	return raw
}

func (r *mcpPermRig) appCall(p mcpPerson, tool string, args map[string]any) (int, string) {
	r.t.Helper()
	return r.call(p.app, http.MethodPost, "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
}

type storedRequest struct {
	status, requested, by, reason, via string
	expires                            bool
}

func (r *mcpPermRig) requests(finding string) []storedRequest {
	r.t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT status, requested_status, requested_by::text, COALESCE(closure_reason, ''),
		COALESCE(requested_via, ''), expires_at IS NOT NULL FROM finding_status_approvals WHERE finding_id = $1 ORDER BY created_at`, finding)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []storedRequest
	for rows.Next() {
		var s storedRequest
		if err := rows.Scan(&s.status, &s.requested, &s.by, &s.reason, &s.via, &s.expires); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func TestMCP_RequestThroughAnApplicationEqualsTheWeb(t *testing.T) {
	r := newMCPRequestRig(t)
	both := []mcpoauth.Scope{mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsPropose}
	body := map[string]any{"requested_status": "false_positive", "closure_reason": "detection_error", "justification": "a test page"}
	args := func(finding string) map[string]any {
		return map[string]any{"finding_id": finding, "status": "false_positive", "closure_reason": "detection_error", "justification": "a test page"}
	}
	for _, c := range []struct {
		role string
		may  bool
	}{{"fixer", true}, {"fix_lead", true}, {"member", true}, {"viewer", false}} {
		t.Run(c.role, func(t *testing.T) {
			p := r.person(r.tenantA, r.slugA, c.role, both...)
			web, app := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
			webCode, webBody := r.call(p.web, http.MethodPost, "/api/v1/findings/"+web+"/approvals", body)
			_, out := r.appCall(p, "propose_finding_status", args(app))
			if got := webCode == http.StatusCreated; got != c.may {
				t.Fatalf("web: %d %.300s, want allowed %v", webCode, webBody, c.may)
			}
			if got := strings.Contains(out, `\"status\":\"proposed\"`); got != c.may {
				t.Fatalf("application: %.400s, want allowed %v", out, c.may)
			}
			fromWeb, fromApp := r.requests(web), r.requests(app)
			if !c.may {
				if len(fromWeb)+len(fromApp) != 0 {
					t.Fatalf("filed without the right: %v %v", fromWeb, fromApp)
				}
				return
			}
			if len(fromWeb) != 1 || len(fromApp) != 1 {
				t.Fatalf("requests: web %v, application %v", fromWeb, fromApp)
			}
			// The same request, which also names the application.
			if fromApp[0].via == "" || fromWeb[0].via != "" || fromApp[0].by != p.id.String() {
				t.Fatalf("web %+v, application %+v", fromWeb[0], fromApp[0])
			}
			fromApp[0].via = ""
			if fromApp[0] != fromWeb[0] || fromApp[0].status != "pending" {
				t.Fatalf("web %+v, application %+v: want equal and pending", fromWeb[0], fromApp[0])
			}
			var status string
			if err := r.db.QueryRowContext(context.Background(), `SELECT status FROM findings WHERE id = $1`, app).Scan(&status); err != nil || status == "false_positive" {
				t.Fatalf("finding status %q, %v: the request must change nothing", status, err)
			}
			// Nothing else opened: neither other moves nor other people's findings.
			for _, st := range []string{"in_progress", "fix_applied", "resolved"} {
				a := args(app)
				a["status"] = st
				if _, out := r.appCall(p, "propose_finding_status", a); !strings.Contains(out, "invalid_argument") {
					t.Errorf("%s: %.300s", st, out)
				}
			}
			for name, hidden := range map[string]string{"other organization": r.findingB, "missing": shared.NewID().String()} {
				if _, out := r.appCall(p, "propose_finding_status", args(hidden)); !strings.Contains(out, "not_found") {
					t.Errorf("%s: %.300s", name, out)
				}
			}
			var calls int
			if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND actor_id = $2
				AND action = 'mcp.tool_called' AND resource_id = 'propose_finding_status'`, r.tenantA.String(), p.id.String()).Scan(&calls); err != nil || calls != 6 {
				t.Errorf("%d audit entries (%v), want one for each of the 6 calls", calls, err)
			}
		})
	}
	if n := len(r.requests(r.findingB)); n != 0 {
		t.Fatalf("%d requests on another organization's finding", n)
	}
}

// The person it was filed for cannot decide it without the right to approve,
// or where a second person is required, and a finding outside the person's assets does not exist.
func TestMCP_RequestKeepsTwoPeopleAndDataScope(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsPropose)
	args := map[string]any{"finding_id": r.findingOut, "status": "false_positive", "closure_reason": "detection_error", "justification": "x"}
	if _, out := r.appCall(p, "propose_finding_status", args); !strings.Contains(out, "not_found") || len(r.requests(r.findingOut)) != 0 {
		t.Fatalf("outside the data scope: %.300s", out)
	}
	args["finding_id"] = r.findingIn
	_, out := r.appCall(p, "propose_finding_status", args)
	var rpc struct {
		Result struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"result"`
	}
	var filed struct {
		ID string `json:"approval_id"`
	}
	if err := json.Unmarshal([]byte(out), &rpc); err != nil || len(rpc.Result.Content) == 0 || json.Unmarshal([]byte(rpc.Result.Content[0].Text), &filed) != nil || filed.ID == "" {
		t.Fatalf("propose: %.400s", out)
	}
	if code, body := r.call(p.web, http.MethodPost, "/api/v1/approvals/"+filed.ID+"/approve", nil); code != http.StatusForbidden {
		t.Fatalf("the fixer approves: %d %.300s", code, body)
	}
	// Not even as the organization's only approver: the owner's own request
	// through an application waits for a second person.
	owner := mcpPerson{id: r.userA, web: r.tokenA, app: r.connect(r.tenantA, r.userA, mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsPropose)}
	other := r.seedFinding(r.tenantA, r.assetIn)
	args["finding_id"] = other
	// The owner sees every finding on the web; the application gets no
	// administrator bypass and sees only what the owner was given.
	if _, out := r.appCall(owner, "propose_finding_status", args); !strings.Contains(out, "not_found") {
		t.Fatalf("administrator bypass through an application: %.400s", out)
	}
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		r.userA.String(), r.tenantA.String(), r.assetIn)
	if _, out := r.appCall(owner, "propose_finding_status", args); !strings.Contains(out, "approval_id") {
		t.Fatalf("propose: %.400s", out)
	}
	var id string
	if err := r.db.QueryRowContext(context.Background(), `SELECT id FROM finding_status_approvals WHERE finding_id = $1`, other).Scan(&id); err != nil {
		t.Fatal(err)
	}
	level := func(v string) {
		r.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{finding_approvals}', jsonb_build_object('fp_approval', $2::text)) WHERE id = $1`,
			r.tenantA.String(), v)
	}
	level("all")
	if code, body := r.call(owner.web, http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil); code < 400 || r.requests(other)[0].status != "pending" {
		t.Fatalf("the owner approves their own application's request: %d %.300s", code, body)
	}
	// Where one person may decide, it is their own decision to settle.
	level("off")
	if code, body := r.call(owner.web, http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil); code != http.StatusOK || r.statusOf(other) != "false_positive" {
		t.Fatalf("the owner settles it where one person may decide: %d %.300s", code, body)
	}
}
