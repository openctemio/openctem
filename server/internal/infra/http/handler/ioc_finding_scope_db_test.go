package handler

// The IOC endpoints against real Postgres: an indicator may link only to a
// finding the caller may see (data scope, assignee, pentest campaign), since
// a matching runtime event reopens it; and the match feed names only such
// findings.

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestIOC_SourceFindingAndMatchesFollowScope_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed handler test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer raw.Close()
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	tenant, other := shared.NewID().String(), shared.NewID().String()
	member, admin := shared.NewID().String(), shared.NewID().String()
	assetIn, assetOut, otherAsset, campaign := shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	fIn, fOut, fAssigned, fPen, fOther := shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	t.Cleanup(func() {
		bg := context.Background()
		for _, tn := range []string{tenant, other} {
			for _, q := range []string{
				`DELETE FROM ioc_matches WHERE tenant_id = $1`, `DELETE FROM iocs WHERE tenant_id = $1`,
				`DELETE FROM findings WHERE tenant_id = $1`, `DELETE FROM pentest_campaigns WHERE tenant_id = $1`,
				`DELETE FROM tenants WHERE id = $1`,
			} {
				_, _ = raw.ExecContext(bg, q, tn)
			}
		}
		for _, u := range []string{member, admin} {
			_, _ = raw.ExecContext(bg, `DELETE FROM users WHERE id = $1`, u)
		}
	})
	for _, tn := range []string{tenant, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'iocs', $2)`, tn, "iocs-"+tn)
	}
	for _, u := range []string{member, admin} {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'iocs')`, u, u+"@iocs.test")
	}
	for _, a := range [][2]string{{assetIn, tenant}, {assetOut, tenant}, {otherAsset, other}} {
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, a[0], a[1], "h-"+a[0])
	}
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, member, tenant, assetIn)
	exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'iocs')`, campaign, tenant)
	finding := func(id, tn, asset, source string) {
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, status, fingerprint)
		      VALUES ($1, $2, $3, $4, 'iocs', 'msg', $5, 'high', 'new', $6)`, id, tn, asset, source, "title-"+id, "fp-"+id)
	}
	finding(fIn, tenant, assetIn, "external")
	finding(fOut, tenant, assetOut, "external")
	finding(fAssigned, tenant, assetOut, "external")
	finding(fPen, tenant, assetIn, "pentest")
	finding(fOther, other, otherAsset, "external")
	exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, fAssigned, member)
	exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, fPen, campaign)

	db := &postgres.DB{DB: raw}
	enforcer := datascope.New(postgres.NewDataScopeRepository(db),
		func(ctx context.Context) datascope.Caller {
			return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
		}, logger.NewNop())
	iocRepo := postgres.NewIOCRepository(db)
	h := NewIOCHandler(iocRepo, logger.NewNop())
	h.SetFindingChecker(postgres.NewFindingRepository(db))
	h.SetMatchLister(iocRepo)
	h.SetDataScope(enforcer)

	as := func(r *http.Request, user string, isAdmin bool) *http.Request {
		c := context.WithValue(r.Context(), middleware.UserIDKey, user)
		c = context.WithValue(c, middleware.IsAdminKey, isAdmin)
		return r.WithContext(c)
	}
	create := func(user string, isAdmin bool, value, findingID string) int {
		t.Helper()
		body := `{"type":"ip","value":"` + value + `","source_finding_id":"` + findingID + `"}`
		w := httptest.NewRecorder()
		h.Create(w, as(pentestDBRequest(http.MethodPost, "/api/v1/iocs", tenant, body, nil), user, isAdmin))
		return w.Code
	}
	for _, c := range []struct {
		name, finding, value string
		want                 int
	}{
		{"in-scope finding", fIn, "198.51.100.1", http.StatusCreated},
		{"finding assigned to the member", fAssigned, "198.51.100.2", http.StatusCreated},
		{"finding outside the member's scope", fOut, "198.51.100.3", http.StatusNotFound},
		{"pentest finding of a campaign the member is not in", fPen, "198.51.100.4", http.StatusNotFound},
		{"another organization's finding", fOther, "198.51.100.5", http.StatusNotFound},
	} {
		if got := create(member, false, c.value, c.finding); got != c.want {
			t.Errorf("restricted member, %s: %d, want %d", c.name, got, c.want)
		}
	}
	if got := create(admin, true, "198.51.100.6", fPen); got != http.StatusCreated {
		t.Errorf("administrator, pentest finding: %d, want 201", got)
	}

	// The match feed: one indicator matched every finding of the tenant.
	var iocID string
	if err := raw.QueryRowContext(ctx, `SELECT id FROM iocs WHERE tenant_id = $1 LIMIT 1`, tenant).Scan(&iocID); err != nil {
		t.Fatal(err)
	}
	for _, fid := range []string{fIn, fOut, fAssigned, fPen} {
		exec(`INSERT INTO ioc_matches (tenant_id, ioc_id, finding_id, reopened) VALUES ($1, $2, $3, true)`, tenant, iocID, fid)
	}
	feed := func(user string, isAdmin bool, perIOC bool) string {
		t.Helper()
		w := httptest.NewRecorder()
		if perIOC {
			r := pentestDBRequest(http.MethodGet, "/api/v1/iocs/"+iocID+"/matches", tenant, "", map[string]string{"id": iocID})
			h.Matches(w, as(r, user, isAdmin))
		} else {
			h.RecentMatches(w, as(pentestDBRequest(http.MethodGet, "/api/v1/iocs/matches", tenant, "", nil), user, isAdmin))
		}
		if w.Code != http.StatusOK {
			t.Fatalf("match feed = %d (%s)", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for _, perIOC := range []bool{false, true} {
		body := feed(member, false, perIOC)
		for _, hidden := range []string{fOut, fPen} {
			if strings.Contains(body, hidden) {
				t.Errorf("restricted member's match feed (per indicator %v) names %s: %s", perIOC, hidden, body)
			}
		}
		for _, shown := range []string{fIn, fAssigned} {
			if !strings.Contains(body, shown) {
				t.Errorf("restricted member's match feed (per indicator %v) misses %s", perIOC, shown)
			}
		}
		if all := feed(admin, true, perIOC); !strings.Contains(all, fOut) || !strings.Contains(all, fPen) {
			t.Errorf("administrator's match feed (per indicator %v) misses findings: %s", perIOC, all)
		}
	}
}
