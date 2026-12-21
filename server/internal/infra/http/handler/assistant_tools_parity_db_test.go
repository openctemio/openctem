package handler

// Parity of the assistant's tools with the person's own REST requests,
// against real Postgres (docs/architecture/ai-assistant.md, "Exactly the
// person's permissions"): for the same person the tool returns the same rows
// as the REST endpoint (administrator, data-scoped member, member with no
// scope row), never a row of another tenant or outside the person's scope,
// and a revoked permission refuses the next call.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type assistantParityFixture struct {
	t       *testing.T
	raw     *sql.DB
	tenant  string
	other   string
	users   map[string]string // admin, member (scope on asset A), noscope
	inScope string            // finding on asset A
	outside string            // finding on asset B (no member scope)
	foreign string            // finding of the other tenant
	secret  string            // the secret written into the in-scope finding
	rest    *VulnerabilityHandler
	mcp     *MCPHandler
}

func newAssistantParityFixture(t *testing.T) *assistantParityFixture {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		testdb.Skipf(t, "DATABASE_URL not set; skipping DB-backed assistant parity test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	fx := &assistantParityFixture{
		t: t, raw: raw, tenant: shared.NewID().String(), other: shared.NewID().String(),
		users:   map[string]string{"admin": shared.NewID().String(), "member": shared.NewID().String(), "noscope": shared.NewID().String()},
		inScope: shared.NewID().String(), outside: shared.NewID().String(), foreign: shared.NewID().String(),
		secret: "ghp_" + strings.Repeat("A1b2C3d4", 5),
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'asp', $2), ($3, 'asp2', $4)`, fx.tenant, "asp-"+fx.tenant, fx.other, "asp-"+fx.other)
	t.Cleanup(func() {
		bg := context.Background()
		for _, tid := range []string{fx.tenant, fx.other} {
			_, _ = raw.ExecContext(bg, `DELETE FROM findings WHERE tenant_id = $1`, tid)
			_, _ = raw.ExecContext(bg, `DELETE FROM user_accessible_assets WHERE tenant_id = $1`, tid)
			_, _ = raw.ExecContext(bg, `DELETE FROM assets WHERE tenant_id = $1`, tid)
			_, _ = raw.ExecContext(bg, `DELETE FROM tenants WHERE id = $1`, tid)
		}
		for _, u := range fx.users {
			_, _ = raw.ExecContext(bg, `DELETE FROM users WHERE id = $1`, u)
		}
	})
	for r, u := range fx.users {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, u, u+"@asp.test", r)
	}
	assetA, assetB, assetX := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES
	      ($1, $2, 'asp-a.example.com', 'domain', 'public', 'high'),
	      ($3, $2, 'asp-b.example.com', 'domain', 'public', 'high'),
	      ($4, $5, 'asp-x.example.com', 'domain', 'public', 'high')`, assetA, fx.tenant, assetB, assetX, fx.other)
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		fx.users["member"], fx.tenant, assetA)
	ins := `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, description, severity, status, fingerprint)
	        VALUES ($1, $2, $3, 'sast', 'asp', $4, $5, 'high', 'new', $6)`
	exec(ins, fx.inScope, fx.tenant, assetA, "in scope finding", "token "+fx.secret+" was found", "asp-"+fx.inScope)
	exec(ins, fx.outside, fx.tenant, assetB, "outside scope finding", "", "asp-"+fx.outside)
	exec(ins, fx.foreign, fx.other, assetX, "other tenant finding", "", "asp-"+fx.foreign)

	db := &postgres.DB{DB: raw}
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, logger.NewNop())
	svc := finding.NewVulnerabilityService(nil, postgres.NewFindingRepository(db), logger.NewNop())
	svc.SetDataScope(enforcer)
	fx.rest = NewVulnerabilityHandler(svc, validator.New(), logger.NewNop())
	fx.mcp = NewMCPHandler(svc, nil, nil, nil, nil, nil, nil, logger.NewNop())
	return fx
}

// session is the person's own session context in the tenant.
func (fx *assistantParityFixture) session(role string, perms ...string) context.Context {
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, fx.tenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, fx.users[role])
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderLocal)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, role == "admin")
	return context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
}

func (fx *assistantParityFixture) restCall(ctx context.Context, fn http.HandlerFunc, target string, params map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range params {
		r.SetPathValue(k, v)
	}
	w := httptest.NewRecorder()
	fn(w, r.WithContext(ctx))
	return w
}

func (fx *assistantParityFixture) toolCall(ctx context.Context, name, args string) SessionToolResult {
	return fx.mcp.SessionTools(nil).Call(ctx, name, json.RawMessage(args))
}

// ids returns the sorted finding ids named in a body, out of the three
// fixture findings.
func (fx *assistantParityFixture) ids(body string) []string {
	out := []string{}
	for _, id := range []string{fx.inScope, fx.outside, fx.foreign} {
		if strings.Contains(body, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func TestAssistantTools_ParityWithREST_DB(t *testing.T) {
	fx := newAssistantParityFixture(t)
	const read = "findings:read"

	want := map[string][]string{
		"admin":   fx.ids(fx.inScope + fx.outside),
		"member":  {fx.inScope},
		"noscope": {},
	}
	for role, expected := range want {
		t.Run("list_findings/"+role, func(t *testing.T) {
			ctx := fx.session(role, read)
			w := fx.restCall(ctx, fx.rest.ListFindings, "/api/v1/findings?per_page=100", nil)
			if w.Code != http.StatusOK {
				t.Fatalf("REST list = %d %s", w.Code, w.Body.String())
			}
			res := fx.toolCall(ctx, "list_findings", `{"limit":100}`)
			if res.Failed() {
				t.Fatalf("tool refused: %+v", res)
			}
			restIDs, toolIDs := fx.ids(w.Body.String()), fx.ids(res.Text)
			if !slices.Equal(restIDs, toolIDs) {
				t.Fatalf("parity: REST %v, tool %v", restIDs, toolIDs)
			}
			if !slices.Equal(toolIDs, expected) {
				t.Fatalf("rows: got %v, want %v", toolIDs, expected)
			}
		})
	}

	for role, ids := range want {
		t.Run("get_finding/"+role, func(t *testing.T) {
			ctx := fx.session(role, read)
			for _, id := range []string{fx.inScope, fx.outside, fx.foreign} {
				w := fx.restCall(ctx, fx.rest.GetFinding, "/api/v1/findings/"+id, map[string]string{"id": id})
				res := fx.toolCall(ctx, "get_finding", `{"finding_id":"`+id+`"}`)
				restOK, toolOK := w.Code == http.StatusOK, !res.Failed()
				if restOK != toolOK {
					t.Fatalf("%s: REST %d, tool %+v", id, w.Code, res)
				}
				if toolOK != slices.Contains(ids, id) {
					t.Fatalf("%s: tool readable=%v, want %v", id, toolOK, slices.Contains(ids, id))
				}
				if !toolOK && res.ErrorCode != mcpErrNotFound {
					t.Fatalf("%s: refusal must not confirm existence: %+v", id, res)
				}
			}
		})
	}

	t.Run("finding_stats", func(t *testing.T) {
		for role, ids := range want {
			ctx := fx.session(role, read)
			w := fx.restCall(ctx, fx.rest.GetFindingStats, "/api/v1/findings/stats", nil)
			var rest struct {
				Total int64 `json:"total"`
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rest) != nil {
				t.Fatalf("%s: REST stats = %d %s", role, w.Code, w.Body.String())
			}
			res := fx.toolCall(ctx, "finding_stats", `{}`)
			var tool struct {
				Total int64 `json:"total"`
			}
			if res.Failed() || json.Unmarshal([]byte(res.Text), &tool) != nil {
				t.Fatalf("%s: tool stats %+v", role, res)
			}
			if rest.Total != tool.Total || tool.Total != int64(len(ids)) {
				t.Fatalf("%s: REST total %d, tool total %d, want %d", role, rest.Total, tool.Total, len(ids))
			}
		}
	})

	t.Run("secret never returned in clear", func(t *testing.T) {
		res := fx.toolCall(fx.session("admin"), "get_finding", `{"finding_id":"`+fx.inScope+`"}`)
		if res.Failed() {
			t.Fatalf("tool refused: %+v", res)
		}
		if strings.Contains(res.Text, fx.secret) {
			t.Fatalf("the secret reached the assistant in clear: %s", res.Text)
		}
	})

	t.Run("permission revoked mid-conversation", func(t *testing.T) {
		if res := fx.toolCall(fx.session("member", read), "list_findings", `{}`); res.Failed() {
			t.Fatalf("first call refused: %+v", res)
		}
		res := fx.toolCall(fx.session("member"), "list_findings", `{}`)
		if res.ErrorCode != mcpErrPermissionDenied || strings.Contains(res.Text, fx.inScope) {
			t.Fatalf("revoked permission still reads: %+v", res)
		}
	})

	t.Run("other tenant", func(t *testing.T) {
		// The other tenant's administrator sees only their own finding.
		ctx := context.WithValue(fx.session("admin"), middleware.TenantIDKey, fx.other)
		res := fx.toolCall(ctx, "list_findings", `{"limit":100}`)
		if res.Failed() {
			t.Fatalf("tool refused: %+v", res)
		}
		if got := fx.ids(res.Text); !slices.Equal(got, []string{fx.foreign}) {
			t.Fatalf("other tenant rows: %v", got)
		}
	})
}
