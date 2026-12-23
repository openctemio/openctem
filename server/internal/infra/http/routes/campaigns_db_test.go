package routes

// GET /api/v1/campaigns over the real route registration and a migrated
// database. Each kind follows its own rule: Test rows only for team members
// (administrators see all), Fix rows with the remediation read permission;
// no kind without its permission or its module; another organization's
// campaigns never; a client gets no progress.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type campaignsModules map[string]bool // module id -> off

func (m campaignsModules) IsReadable(_ context.Context, _, module string) bool { return !m[module] }

func TestCampaignsList_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set; skipping campaigns list DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach test DB: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenantA, tenantB := shared.NewID().String(), shared.NewID().String()
	member, client, other := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	removed, foreign := shared.NewID().String(), shared.NewID().String()
	for _, tid := range []string{tenantA, tenantB} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'cl', $2)`, tid, "cl-"+tid)
	}
	for _, u := range []string{member, client, other, removed, foreign} {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'cl')`, u, u+"@cl.test")
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, tid := range []string{tenantA, tenantB} {
			_, _ = db.ExecContext(bg, `DELETE FROM pentest_campaign_members WHERE tenant_id = $1`, tid)
			_, _ = db.ExecContext(bg, `DELETE FROM pentest_campaigns WHERE tenant_id = $1`, tid)
			_, _ = db.ExecContext(bg, `DELETE FROM remediation_campaigns WHERE tenant_id = $1`, tid)
			_, _ = db.ExecContext(bg, `DELETE FROM tenants WHERE id = $1`, tid)
		}
		for _, u := range []string{member, client, other, removed, foreign} {
			_, _ = db.ExecContext(bg, `DELETE FROM tenant_members WHERE user_id = $1`, u)
			_, _ = db.ExecContext(bg, `DELETE FROM users WHERE id = $1`, u)
		}
	})

	base := time.Now().Add(-time.Hour)
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	ids := map[string]string{}
	test := func(key, tenant, status, typ string, created time.Time) {
		id := shared.NewID().String()
		ids[key] = id
		exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, status, type, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $6)`, id, tenant, key, status, typ, created)
	}
	fix := func(key, tenant, status, typ string, created time.Time) {
		id := shared.NewID().String()
		ids[key] = id
		exec(`INSERT INTO remediation_campaigns (id, tenant_id, name, status, type, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $6)`, id, tenant, key, status, typ, created)
	}
	addMember := func(campaign, user, role string) {
		exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`,
			tenantA, ids[campaign], user, role)
	}
	test("t-mine", tenantA, "in_progress", "pentest", at(1))
	test("t-not-mine", tenantA, "planning", "red_team", at(2))
	test("t-archived", tenantA, "archived", "pentest", at(3))
	test("t-client", tenantA, "reporting", "pentest", at(4))
	fix("f-active", tenantA, "active", "fix", at(5))
	fix("f-emergency", tenantA, "draft", "emergency", at(6))
	fix("f-done", tenantA, "completed", "fix", at(7))
	test("t-other-org", tenantB, "in_progress", "pentest", at(8))
	fix("f-other-org", tenantB, "active", "fix", at(9))
	addMember("t-mine", member, "lead")
	addMember("t-archived", member, "tester")
	addMember("t-client", member, "tester")
	addMember("t-client", client, "client")

	// Fix owners: a current member is named; one who left and one of another
	// organization are never named.
	exec(`UPDATE users SET name = 'Lena Lead' WHERE id = $1`, member)
	exec(`UPDATE users SET name = 'Gone Person' WHERE id = $1`, removed)
	exec(`UPDATE users SET name = 'Foreign Person' WHERE id = $1`, foreign)
	exec(`INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, 'member', 'active')`, member, tenantA)
	exec(`INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, 'member', 'offboarded')`, removed, tenantA)
	exec(`INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, 'member', 'active')`, foreign, tenantB)
	exec(`UPDATE remediation_campaigns SET assigned_to = $1 WHERE id = $2`, member, ids["f-active"])
	exec(`UPDATE remediation_campaigns SET assigned_to = $1 WHERE id = $2`, removed, ids["f-emergency"])
	exec(`UPDATE remediation_campaigns SET assigned_to = $1 WHERE id = $2`, foreign, ids["f-done"])

	pg := &postgres.DB{DB: db}
	members := postgres.NewPentestCampaignMemberRepository(pg)
	psvc := compliance.NewPentestService(
		postgres.NewPentestCampaignRepository(pg), postgres.NewFindingRepository(pg),
		postgres.NewPentestRetestRepository(pg), postgres.NewPentestTemplateRepository(pg),
		postgres.NewPentestReportRepository(pg), logger.NewNop(),
	)
	psvc.SetCampaignMemberRepository(members)
	ph := handler.NewPentestHandler(psvc, nil, validator.New(), logger.NewNop())
	fh := handler.NewRemediationCampaignHandler(exposure.NewRemediationCampaignService(postgres.NewRemediationCampaignRepository(pg), logger.NewNop()), logger.NewNop())
	fh.SetMemberNamer(postgres.NewScopeActorRepository(pg))

	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := r.Context()
			c = context.WithValue(c, middleware.UserIDKey, r.Header.Get("X-Test-User"))
			c = context.WithValue(c, middleware.TenantIDKey, r.Header.Get("X-Test-Tenant"))
			c = context.WithValue(c, middleware.IsAdminKey, r.Header.Get("X-Test-Admin") == "1")
			perms := []string{}
			if p := r.Header.Get("X-Test-Perms"); p != "" {
				perms = strings.Split(p, ",")
			}
			c = context.WithValue(c, middleware.PermissionsKey, perms)
			next.ServeHTTP(w, r.WithContext(c))
		})
	}
	modules := campaignsModules{}
	router := infrahttp.NewChiRouter()
	registerCampaignRoutes(router, handler.NewCampaignsHandler(ph, fh, modules, logger.NewNop()), Middleware(auth), nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)

	both := permission.PentestCampaignsRead.String() + "," + permission.RemediationRead.String()
	type page struct {
		Data []struct {
			Kind, ID, Type, Name, Stage string
			MyRole                      string   `json:"my_role"`
			Progress                    *float64 `json:"progress"`
			LeadName                    string   `json:"lead_name"`
		} `json:"data"`
		Total int      `json:"total"`
		Kinds []string `json:"kinds"`
	}
	list := func(tenant, user, perms string, admin bool, query string) (int, page) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/campaigns/"+query, nil)
		req.Header.Set("X-Test-Tenant", tenant)
		req.Header.Set("X-Test-User", user)
		req.Header.Set("X-Test-Perms", perms)
		if admin {
			req.Header.Set("X-Test-Admin", "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var p page
		_ = json.NewDecoder(resp.Body).Decode(&p)
		return resp.StatusCode, p
	}
	names := func(p page) []string {
		out := make([]string, 0, len(p.Data))
		for _, d := range p.Data {
			out = append(out, d.Name)
		}
		return out
	}
	want := func(label string, got page, names2 ...string) {
		t.Helper()
		if g := names(got); !slices.Equal(g, names2) {
			t.Errorf("%s: got %v, want %v", label, g, names2)
		}
		if got.Total != len(names2) && !strings.Contains(label, "page") {
			t.Errorf("%s: total %d, want %d", label, got.Total, len(names2))
		}
	}

	// A member with both permissions: their Test campaigns and every Fix
	// campaign, newest first, open ones by default; never another org's.
	code, p := list(tenantA, member, both, false, "")
	if code != http.StatusOK {
		t.Fatalf("member list: %d", code)
	}
	want("member", p, "f-emergency", "f-active", "t-client", "t-mine")
	if !slices.Equal(p.Kinds, []string{"test", "fix"}) {
		t.Errorf("kinds = %v", p.Kinds)
	}
	for _, d := range p.Data {
		if d.Name == "t-mine" && (d.MyRole != "lead" || d.Stage != "work" || d.Type != "pentest") {
			t.Errorf("t-mine item: %+v", d)
		}
		if d.Name == "f-active" && d.LeadName != "Lena Lead" {
			t.Errorf("f-active lead name = %q", d.LeadName)
		}
		if d.Name == "f-emergency" && d.LeadName != "" {
			t.Errorf("a member who left was named: %q", d.LeadName)
		}
		if d.Name == "f-emergency" && (d.Kind != "fix" || d.Stage != "plan" || d.Type != "emergency") {
			t.Errorf("f-emergency item: %+v", d)
		}
	}

	// Closed stages: the archived Test campaign and the completed Fix one.
	_, p = list(tenantA, member, both, false, "?stage=closed")
	want("closed", p, "f-done", "t-archived")
	for _, d := range p.Data {
		if d.Name == "f-done" && d.LeadName != "" {
			t.Errorf("an owner of another organization was named: %q", d.LeadName)
		}
	}

	// An administrator sees every Test campaign of the organization.
	_, p = list(tenantA, other, both, true, "?kind=test")
	want("admin tests", p, "t-client", "t-not-mine", "t-mine")

	// Only one kind's permission: only that kind.
	_, p = list(tenantA, member, permission.RemediationRead.String(), false, "")
	want("fix only", p, "f-emergency", "f-active")
	if !slices.Equal(p.Kinds, []string{"fix"}) {
		t.Errorf("fix-only kinds = %v", p.Kinds)
	}
	_, p = list(tenantA, member, permission.PentestCampaignsRead.String(), false, "")
	want("test only", p, "t-client", "t-mine")

	// No permission of either kind: refused by the route.
	if code, _ := list(tenantA, member, permission.FindingsRead.String(), false, ""); code != http.StatusForbidden {
		t.Errorf("no campaign permission: got %d, want 403", code)
	}

	// Another organization's people see none of this organization's rows.
	_, p = list(tenantB, other, both, true, "?stage=plan,work,report,follow_up,closed,on_hold,canceled")
	want("other org", p, "f-other-org", "t-other-org")

	// A client gets no progress.
	_, p = list(tenantA, client, permission.PentestCampaignsRead.String(), false, "")
	want("client", p, "t-client")
	if len(p.Data) == 1 && p.Data[0].Progress != nil {
		t.Errorf("client sees progress %v", *p.Data[0].Progress)
	}

	// Type filter and the merged pages.
	_, p = list(tenantA, member, both, false, "?type=emergency,red_team")
	want("types", p, "f-emergency")
	_, p = list(tenantA, member, both, false, "?per_page=1&page=2")
	want("page 2", p, "f-active")
	if p.Total != 4 {
		t.Errorf("page 2 total = %d, want 4", p.Total)
	}

	// The pentest module off: no Test rows and no test kind.
	modules["pentest"] = true
	_, p = list(tenantA, member, both, false, "")
	want("pentest off", p, "f-emergency", "f-active")
	delete(modules, "pentest")

	// Bad input.
	for _, q := range []string{"?kind=check", "?type=phishing", "?stage=done", "?per_page=100&page=11"} {
		if code, _ := list(tenantA, member, both, false, q); code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", q, code)
		}
	}
}
