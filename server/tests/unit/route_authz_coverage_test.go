package unit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// Fail-closed by construction: every HTTP route must EITHER carry a permission
// gate (middleware.Require*/RequireTeam*/RequireOwner…) OR be explicitly listed
// as public/self-scoped/machine-authenticated in routeAuthzAllowlist below.
// A new data route shipped without a gate — the exact bug that compiles, lints
// and unit-tests clean then exposes tenant data — fails HERE instead.
//
// See docs/authz-audit.md AUTHZ-02. This parses the route source (AST) rather
// than walking the built router because the source names WHICH gate is applied;
// the chi middleware chain at runtime only exposes opaque closures.
//
// Gated is not enough for a mutating route: one a holder of only `:read`
// permissions passes must be listed in inHandlerAuthz
// (route_write_least_privilege_test.go) with the rule really applied.

// gateFuncs are the middleware constructors that constitute an authorization
// gate. Any of these appearing in a route's middleware args (directly, inside
// an append(...), or inside a middleware-slice variable spread into the call)
// marks the route as gated.
var gateFuncs = map[string]bool{
	"Require": true, "RequireAny": true, "RequireAll": true,
	"RequireAdmin": true, "RequireOwner": true,
	"RequireTeamAdmin": true, "RequireTeamOwner": true, "RequireTeamRole": true,
	"RequireMinTeamRole": true, "RequireRole": true, "RequirePermission": true,
	"RequireTenantRole": true, "RequireMinTenantRole": true, "RequirePlatformAdmin": true,
	// RequirePermissionOrSelf: the permission, or the path names the caller.
	"RequirePermissionOrSelf": true,
}

// routeAuthzAllowlist enumerates routes that are legitimately NOT permission-
// gated, each with the reason. Keys are "METHOD /path" (path as written in the
// source, with {param} placeholders). Adding a route here is a SECURITY-
// sensitive change — it declares a route public/self/machine-scoped.
var routeAuthzAllowlist = map[string]string{
	"POST /api/v1/client-errors":      "public on purpose: the web console reports an error kind and class (fixed sets), the route template and the web build version (shape-checked; never an address, message or user detail; nothing stored) for operator alerting, also before sign-in; per-address and overall rate limits",
	"GET /api/v1/announcements":       "any signed-in user (authMiddleware): the platform operator's active notices for the banner; plain text, no tenant data",
	"GET /api/v1/licenses":            "any signed-in user (authMiddleware): third-party notices for About > Open-source licenses; no tenant data, not public so exact dependency versions are not handed to anonymous clients",
	"GET /api/v1/version":             "any signed-in user (authMiddleware): build identity for Help > About; no tenant data, and kept off the public /health",
	"GET /api/v1/brand":               "public on purpose: the instance brand (product name, color, links, image URLs) the sign-in page shows; no secret, no tenant data; set only by server configuration",
	"GET /api/v1/brand/images/{kind}": "public on purpose: the instance brand images, validated at startup and served with nosniff and a sandbox policy",
	"GET /api/v1/legal":               "public on purpose: the operator's legal links, legal page values and security.txt contact, shown to visitors before sign-in; no secret, no tenant data; written only by the admin console (RFC-079)",
	// CI runner identity (RFC-051): machine credentials, not permissions.
	"POST /api/v1/ci/oidc/exchange":                    "public: a CI provider's signed OIDC token is the credential, verified against the tenant's trust configurations; per-IP rate limit; every refusal is the same 401",
	"POST /api/v1/ci/runs/{id}/results":                "CI run token (AuthenticateRun): 15-minute token bound to one run on one repository asset; tenant from the token",
	"GET /api/v1/ci/runs/{id}/results/{report_id}":     "CI run token (AuthenticateRun): the state of one of the run's own uploads; another run's upload is 404",
	"POST /api/v1/ci/runs/{id}/baseline-diff":          "CI run token (AuthenticateRun): the run's repository only",
	"POST /api/v1/ci/runs/{id}/evaluate":               "CI run token (AuthenticateRun): the run's own verdict",
	"POST /hooks/jira-integrations/{integration_id}":   "public: the URL names one Jira integration and its own secret (X-Hub-Signature, HMAC-SHA256 over the raw body) is the credential, verified before anything is parsed; replayed and stale deliveries refused; per-IP and per-integration limits",
	"POST /hooks/github-integrations/{integration_id}": "public: the URL names one GitHub integration and its own secret (X-Hub-Signature-256, HMAC-SHA256 over the raw body) is the credential, verified before anything is parsed; replays refused by body hash and delivery id (store mandatory); events for repositories outside the integration's organization refused; per-IP and per-integration limits",
	"POST /hooks/content-sources/{id}":                 "public: the URL names one rule source and its own webhook secret (header, SHA-256 compared in constant time) is the credential; the call carries no content and only queues a sync; every refusal is the same 401; per-IP, per-source and per-hour limits",
	"POST /api/v1/hooks/github-app":                    "public: the GitHub App webhook secret (HMAC-SHA256 over the raw body) is the credential, verified before anything is read; per-IP limit; only installation status events change anything (RFC-077)",
}

// allowlistPrefixes: groups of routes authenticated by a non-permission gate
// (public auth flow, sensor API-key, SCIM/MCP bearer, webhooks HMAC, or
// self-scoped /me + /users/me where the handler scopes to the caller).
var allowlistPrefixes = []struct{ prefix, reason string }{
	{"/api/v1/auth", "public auth flow / self-scoped (login, register, oauth, sso, saml, logout)"},
	{"/api/v1/proxy-test-echoes", "public by design: the page a sensor requests through the proxy under test; the path carries the token of one live proxy_test command, anything else is 404; rate limited per address; answers only the caller's own address"},
	{"/api/v1/users/me", "self-scoped: acts only on the authenticated user"},
	{"/api/v1/me/", "self-scoped: /me/* reads the caller's own perms/modules/roles"},
	{"/api/v1/notifications", "tenant+user-scoped in handler"},
	{"/api/v1/assistant/conversations", "self-scoped: the caller's own assistant conversations, tenant+user from the session in every query; API keys and MCP connections refused; an answer reads only through the caller's own gated requests"},
	{"/api/v1/assistant/status", "self-scoped: whether the caller's organization has the assistant on; no organization data; API keys and MCP connections refused"},
	{"/api/v1/me/ai-access", "self-scoped: whether the caller may use AI in their organization, and up to three names of owners or administrators who can give it"},
	{"/api/v1/invitations/", "invitation token IS the authorization"},
	{"/api/v2/sensor", "sensor protocol v2 (RFC-026): only the sensor authenticator (SensorResultsV2Handler.Authenticate); tenant from the key, user JWT/cookie/oct_ refused"},
	{"/api/v1/platform/", "platform sensor API-key / self-scoped stats"},
	{"/api/v1/admin", "platform-admin realm: AdminAuthMiddleware (X-Admin-API-Key or console session cookie, RFC-022) + RequireRole; /admin/auth/login|mfa|logout are the public console login steps (rate-limited); not tenant-permission-gated"},
	{"/scim/v2", "SCIM per-tenant bearer token auth (routes live at /scim/v2, not /api/v1)"},
	{"/api/v1/scim", "SCIM per-tenant bearer token auth"},
	{"/api/v1/mcp", "MCP oct_ API-key auth"},
	{"/api/v1/mcp-access/my-connections", "self: a browser-session user lists, changes and ends only their own MCP connections (the handler filters by the caller); API keys refused"},
	{"/api/v1/mcp-access/my-agents", "self: a browser-session user lists only the applications they connected and chooses which work each may be given (person and organization bound in SQL); it grants no permission; API keys and MCP tokens refused"},
	{"/api/v1/mcp-access/my-reach", "self: how many assets a connection of the caller would read, and whether their own role may allow all organization data; no other person, no organization total; API keys refused"},
	{"/api/v1/mcp-access/status", "auth-only self read: which ways to connect an AI application work in the caller's own organization (at all, API keys, a typed code, DPoP), on or off, nothing else of the policy; API keys refused"},
	{"/api/v1/mcp-access/skills", "auth-only static file: the skills for AI applications built into the server, the same for every organization, no tenant data; API keys refused"},
	{"/api/v1/mcp-access/confirmations", "self: the connection's own user approves or denies a write action in their browser session (the handler checks the owner); API keys refused"},
	{"/.well-known/oauth-protected-resource", "public OAuth Protected Resource Metadata of the MCP endpoint (RFC 9728, RFC-062): static, no tenant data"},
	{"/.well-known/oauth-authorization-server", "public OAuth authorization server metadata of the MCP endpoint (RFC 8414, RFC-062): static, no tenant data"},
	{"/oauth/", "OAuth endpoints of the MCP authorization server (RFC-062): public by protocol; authorize only stores a request for the consent page, token and revoke are bound to a PKCE-protected code or a hashed token of the presenting client"},
	{"/api/v1/oauth/", "self-scoped (RFC-062 consent): the signed-in session answers its own MCP consent request in its current organization; the grant never exceeds what the user holds, API keys refused (APIKeyRouteDenied)"},
	{"/api/v1/tenants", "base-auth + RequireMembership/RequireTeam* (role-gated, not permission-gated)"},
	{"/api/v1/sensors/install/seccomp-profile", "public static file: the open-source sensor release's seccomp profile, the same for every organization, no tenant data; rate limited per IP"},
	{"/api/v1/sensors/platform-ca", "public static file: the platform's CA certificates (PLATFORM_CA_CERT_FILE, certificates only, never a key), the same for every organization, no tenant data; rate limited per IP; 404 when not configured"},
	{"/api/v1/module-presets", "auth-only catalog read (public preset list)"},
	{"/api/v1/threat-intel/freshness", "auth-only, platform-wide state: whether the platform's vulnerability data is current and since when (the stale-data banner every signed-in user sees); no organization data, answered from one cached platform setting"},
	{"/api/v1/validation/evidence", "sensor API-key auth"},
	{"/health", "public liveness"},
	{"/ready", "public readiness"},
	{"/metrics", "MetricsAuth bearer (fail-closed 404)"},
	{"/openapi.yaml", "API spec: public outside production, signed-in users in production"},
	{"/docs", "API reference page: outside production only"},
	{"/api/v1/ws", "session (cookie or Bearer, no API keys) through the tenant chain: SSO enforcement, IP allowlist, RequireTenant, active membership (realtimeMiddlewares, RFC-045); socket bound to the session and closed on revocation or expiry; channels authorized per subscription by Hub.defaultAuthorize"},
}

// routePathArg resolves a route path argument: a string literal, or one of the
// protov2 path constants the sensor protocol mounts are named by.
func routePathArg(e ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		p, err := strconv.Unquote(v.Value)
		return p, err == nil
	case *ast.SelectorExpr:
		if pkg, ok := v.X.(*ast.Ident); ok && pkg.Name == "protov2" {
			p, ok := protov2.Paths[v.Sel.Name]
			return p, ok
		}
	}
	return "", false
}

type routeRec struct {
	method, path, pos string
	gated             bool
	// stepUp: a step-up gate that refuses API keys whatever the policy
	// (requireStepUp, the critical core, or requireStepUpSensitive and the
	// closing gates, the sensitive tier) is in the route's or an enclosing
	// group's middleware arguments. stepUpTier names the most demanding:
	// "critical", "sensitive" or "".
	stepUp     bool
	stepUpTier string
	// handlerType and handlerMethod name the handler argument, e.g.
	// TenantHandler and OffboardMember for tenantH.OffboardMember. The type
	// is resolved from the registering function's parameters; it is "" when
	// the receiver is a local variable.
	handlerType, handlerMethod string
	// fn is the function that registers the route (registerXRoutes).
	fn string
	// module is the module gate in the route's or an enclosing group's
	// middleware: "const:<ModuleX constant>" for a RequireModule(moduledom.X)
	// call, "param:<name>" for a gate parameter of the registering function
	// (a parameter whose name ends in Gate, resolved at its call sites), ""
	// for none.
	module string
}

// exprContainsCall reports whether e calls a function or method named name.
func exprContainsCall(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if ce, ok := n.(*ast.CallExpr); ok {
			switch f := ce.Fun.(type) {
			case *ast.Ident:
				found = found || f.Name == name
			case *ast.SelectorExpr:
				found = found || f.Sel.Name == name
			}
		}
		return !found
	})
	return found
}

// paramTypes maps each parameter of fn to its type name without package or
// pointer: h *handler.TenantHandler gives "h": "TenantHandler".
func paramTypes(fn *ast.FuncDecl) map[string]string {
	out := map[string]string{}
	if fn.Type.Params == nil {
		return out
	}
	for _, field := range fn.Type.Params.List {
		t := field.Type
		if st, ok := t.(*ast.StarExpr); ok {
			t = st.X
		}
		var name string
		switch v := t.(type) {
		case *ast.Ident:
			name = v.Name
		case *ast.SelectorExpr:
			name = v.Sel.Name
		}
		for _, n := range field.Names {
			out[n.Name] = name
		}
	}
	return out
}

func exprContainsGate(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if ce, ok := n.(*ast.CallExpr); ok {
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
				// middleware.RequireX(...) — match on the method name; the
				// package qualifier is elided so a rename of the import alias
				// doesn't silently disable the check.
				if gateFuncs[sel.Sel.Name] {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// parseRoutes reads every route registered in internal/infra/http/routes from
// the source: method, full path (chi groups resolved), whether a permission
// gate applies, and where it is registered. Shared by the authz coverage gate
// and the data-surface classification gate.
//
//nolint:cyclop,gocognit // the AST walk, moved unchanged out of TestEveryRouteIsGatedOrAllowlisted
func parseRoutes(t *testing.T) []routeRec {
	t.Helper()
	root := repoRoot(t)
	routesDir := filepath.Join(root, "internal", "infra", "http", "routes")
	entries, err := os.ReadDir(routesDir)
	if err != nil {
		t.Fatalf("read routes dir: %v", err)
	}

	var routes []routeRec
	fset := token.NewFileSet()

	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(routesDir, ent.Name())
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", ent.Name(), perr)
		}

		// argGates reports whether any middleware arg (after the path+handler)
		// is/contains a gate, or spreads a known-gated middleware-slice var.
		argGates := func(args []ast.Expr, gatedVars map[string]bool) bool {
			for _, a := range args {
				if exprContainsGate(a) {
					return true
				}
				if id, ok := a.(*ast.Ident); ok && gatedVars[id.Name] {
					return true
				}
			}
			return false
		}

		// collectGatedVars gathers, for a block, the middleware-slice vars whose
		// assigned RHS contains a gate (so spreading them gates a route).
		collectGatedVars := func(block *ast.BlockStmt, parent map[string]bool) map[string]bool {
			gv := map[string]bool{}
			for k := range parent {
				gv[k] = true
			}
			ast.Inspect(block, func(m ast.Node) bool {
				if as, ok := m.(*ast.AssignStmt); ok {
					for i, lhs := range as.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && i < len(as.Rhs) && exprContainsGate(as.Rhs[i]) {
							gv[id.Name] = true
						}
					}
				}
				return true
			})
			return gv
		}

		fileName := ent.Name()

		// process walks a block, resolving chi .Group(prefix, fn, mws...) nesting
		// so a route's recorded path is the FULL path and it inherits any gate
		// applied at the group level.
		stepUpArgs := func(args []ast.Expr) string {
			tier := ""
			for _, a := range args {
				if exprContainsCall(a, "requireStepUp") {
					return "critical"
				}
				for _, name := range []string{"requireStepUpSensitive", "requireStepUpWhenClosing", "requireStepUpWhenConfirming", "requireStepUpWhenImportCloses"} {
					if exprContainsCall(a, name) {
						tier = "sensitive"
					}
				}
			}
			return tier
		}
		strongerTier := func(a, b string) string {
			if a == "critical" || b == "critical" {
				return "critical"
			}
			if a != "" {
				return a
			}
			return b
		}
		var params map[string]string // the enclosing FuncDecl's parameter types
		var curFn string             // the enclosing FuncDecl's name

		// moduleVars maps a middleware-slice var to the module gate its RHS
		// contains (see routeRec.module).
		collectModuleVars := func(block *ast.BlockStmt, parent map[string]string) map[string]string {
			mv := map[string]string{}
			for k, v := range parent {
				mv[k] = v
			}
			ast.Inspect(block, func(m ast.Node) bool {
				if as, ok := m.(*ast.AssignStmt); ok {
					for i, lhs := range as.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && i < len(as.Rhs) {
							if mod := moduleGateOf(as.Rhs[i], mv); mod != "" {
								mv[id.Name] = mod
							}
						}
					}
				}
				return true
			})
			return mv
		}
		argModule := func(args []ast.Expr, mv map[string]string) string {
			for _, a := range args {
				if mod := moduleGateOf(a, mv); mod != "" {
					return mod
				}
			}
			return ""
		}
		var moduleVars map[string]string

		var process func(block *ast.BlockStmt, prefix string, inheritedGated bool, inheritedStepUp string, gatedVars map[string]bool)
		process = func(block *ast.BlockStmt, prefix string, inheritedGated bool, inheritedStepUp string, gatedVars map[string]bool) {
			gv := collectGatedVars(block, gatedVars)
			outerModuleVars := moduleVars
			moduleVars = collectModuleVars(block, moduleVars)
			defer func() { moduleVars = outerModuleVars }()
			ast.Inspect(block, func(m ast.Node) bool {
				ce, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := ce.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				recv, ok := sel.X.(*ast.Ident)
				if !ok || (recv.Name != "r" && recv.Name != "router") {
					return true
				}

				// Nested group: X.Group("/prefix", func(r Router){...}, mws...)
				if sel.Sel.Name == "Group" && len(ce.Args) >= 2 {
					gp, ok := routePathArg(ce.Args[0])
					if !ok {
						return true
					}
					var body *ast.BlockStmt
					for _, a := range ce.Args[1:] {
						if fl, ok := a.(*ast.FuncLit); ok {
							body = fl.Body
							break
						}
					}
					groupGated := inheritedGated || argGates(ce.Args[2:], gv)
					if mod := argModule(ce.Args[2:], moduleVars); mod != "" {
						saved := moduleVars
						moduleVars = map[string]string{}
						for k, v := range saved {
							moduleVars[k] = v
						}
						moduleVars[groupModuleKey] = mod
						defer func() { moduleVars = saved }()
					}
					groupStepUp := strongerTier(inheritedStepUp, stepUpArgs(ce.Args[2:]))
					if body != nil {
						process(body, prefix+gp, groupGated, groupStepUp, gv)
					}
					return false // children handled by the recursive call
				}

				switch sel.Sel.Name {
				case "GET", "POST", "PUT", "PATCH", "DELETE":
				default:
					return true
				}
				if len(ce.Args) == 0 {
					return true
				}
				p, ok := routePathArg(ce.Args[0])
				if !ok {
					return true
				}
				tier := strongerTier(inheritedStepUp, stepUpArgs(ce.Args[1:]))
				rec := routeRec{
					method:     sel.Sel.Name,
					path:       prefix + p,
					gated:      inheritedGated || argGates(ce.Args[1:], gv),
					stepUp:     tier != "",
					stepUpTier: tier,
					pos:        fileName + ":" + itoa(fset.Position(ce.Pos()).Line),
					fn:         curFn,
				}
				rec.module = argModule(ce.Args[1:], moduleVars)
				if rec.module == "" {
					rec.module = moduleVars[groupModuleKey]
				}
				if len(ce.Args) > 1 {
					if hs, ok := ce.Args[1].(*ast.SelectorExpr); ok {
						rec.handlerMethod = hs.Sel.Name
						if id, ok := hs.X.(*ast.Ident); ok {
							rec.handlerType = params[id.Name]
						}
					}
				}
				routes = append(routes, rec)
				return true
			})
		}

		ast.Inspect(f, func(n ast.Node) bool {
			if fn, ok := n.(*ast.FuncDecl); ok && fn.Body != nil {
				params = paramTypes(fn)
				curFn = fn.Name.Name
				moduleVars = map[string]string{}
				process(fn.Body, "", false, "", map[string]bool{})
			}
			return true
		})
	}

	if len(routes) < 100 {
		t.Fatalf("parsed only %d routes — the AST matcher is broken, not the code", len(routes))
	}
	return routes
}

func TestEveryRouteIsGatedOrAllowlisted(t *testing.T) {
	routes := parseRoutes(t)

	allowed := func(p string) bool {
		for _, ap := range allowlistPrefixes {
			if pathHasPrefix(p, ap.prefix) {
				return true
			}
		}
		return false
	}

	var ungated []string
	gatedN := 0
	for _, r := range routes {
		if r.gated {
			gatedN++
			continue
		}
		if allowed(r.path) {
			continue
		}
		if _, ok := routeAuthzAllowlist[r.method+" "+r.path]; ok {
			continue
		}
		ungated = append(ungated, r.method+" "+r.path+"  ("+r.pos+")")
	}
	sort.Strings(ungated)

	t.Logf("routes parsed=%d gated=%d ungated-unallowlisted=%d", len(routes), gatedN, len(ungated))
	if len(ungated) > 0 {
		t.Errorf("routes with NO permission gate and NOT on the public/self/machine allowlist "+
			"— add a middleware.Require*, or (if intentionally public) add it to allowlistPrefixes/routeAuthzAllowlist with a reason:\n  %s",
			strings.Join(ungated, "\n  "))
	}
}

// groupModuleKey carries an enclosing group's module gate in moduleVars.
const groupModuleKey = "\x00group"

// moduleGateOf reports the module gate an expression contains: a
// X.RequireModule(moduledom.ModuleY) call ("const:ModuleY"), a gate
// parameter ("param:<name>": an identifier ending in Gate), or a var already
// known to hold one.
func moduleGateOf(e ast.Expr, vars map[string]string) string {
	found := ""
	ast.Inspect(e, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "RequireModule" && len(x.Args) == 1 {
				if c, ok := x.Args[0].(*ast.SelectorExpr); ok {
					found = "const:" + c.Sel.Name
					return false
				}
			}
		case *ast.SelectorExpr:
			return false // h.ModuleGate and the like: not a gate value by itself
		case *ast.Ident:
			if strings.HasSuffix(x.Name, "Gate") {
				found = "param:" + x.Name
				return false
			}
			if v, ok := vars[x.Name]; ok {
				found = v
				return false
			}
		}
		return true
	})
	return found
}

// pathHasPrefix matches on a path-segment boundary: "/api/v1/mcp" covers
// "/api/v1/mcp" and "/api/v1/mcp/...", never "/api/v1/mcp-access/...".
func pathHasPrefix(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, strings.TrimSuffix(prefix, "/")+"/")
}

func TestPathHasPrefix_SegmentBoundary(t *testing.T) {
	for _, tc := range []struct {
		p, prefix string
		want      bool
	}{
		{"/api/v1/mcp", "/api/v1/mcp", true},
		{"/api/v1/mcp/tools", "/api/v1/mcp", true},
		{"/api/v1/mcp-access/connections", "/api/v1/mcp", false},
		{"/api/v1/scim-tokens", "/api/v1/scim", false},
		{"/api/v1/scim/Users", "/api/v1/scim", true},
		{"/api/v1/auth/login", "/api/v1/auth/", true},
	} {
		if got := pathHasPrefix(tc.p, tc.prefix); got != tc.want {
			t.Errorf("pathHasPrefix(%q, %q) = %v, want %v", tc.p, tc.prefix, got, tc.want)
		}
	}
}
