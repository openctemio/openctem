package routes

// Endpoints under a path exclusion are recorded excluded-untested, naming
// the exclusion (RFC-056 WS10): the tenant learns what lies behind it, and
// nothing targets it. A method-scoped exclusion leaves the other methods
// testable.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestIngest_WebEndpointsUnderAPathExclusion_DB(t *testing.T) {
	h, agt := newWebEndpointHarness(t)
	db := &postgres.DB{DB: h.db}
	all, writes := shared.NewID(), shared.NewID()
	ins := `INSERT INTO scope_exclusions (id, tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, path_prefix, methods)
		VALUES ($1, $2, 'path', $3, 'fragile', 'active', 'a', NOW(), 'c', $4, $5::text[])`
	for _, args := range [][]any{
		{all.String(), h.tenantID, "*/admin/debug", "/admin/debug", "{}"},
		{writes.String(), h.tenantID, "*.web-ex.test/orders", "/orders", "{POST,DELETE}"},
	} {
		if _, err := h.db.Exec(ins, args...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = h.db.Exec(`DELETE FROM scope_exclusions WHERE tenant_id = $1`, h.tenantID) })

	h.ingest.SetExclusionSource(scopeapp.NewService(postgres.NewScopeTargetRepository(db), postgres.NewScopeExclusionRepository(db),
		postgres.NewAssetRepository(db), logger.NewNop()))
	report := &ctis.Report{
		Version: ctis.SchemaVersion, Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Channel: ctis.ChannelScanner},
		Tool: &ctis.Tool{Name: "katana", Techniques: []ctis.Technique{ctis.TechniqueDAST}},
		Endpoints: []ctis.Endpoint{
			{Origin: "https://shop.web-ex.test", Method: "GET", Path: "/admin/debug/vars", Source: ctis.EndpointSourceJS},
			{Origin: "https://shop.web-ex.test", Method: "GET", Path: "/orders/1"},
			{Origin: "https://shop.web-ex.test", Method: "POST", Path: "/orders/1"},
			{Origin: "https://shop.web-ex.test", Method: "GET", Path: "/catalog"},
		},
	}
	out, err := h.ingest.Ingest(context.Background(), agt, ingest.Input{Report: report})
	if err != nil {
		t.Fatal(err)
	}
	if out.EndpointsCreated != 4 {
		t.Fatalf("created %d, want 4 (excluded endpoints are recorded, not dropped); errors %v", out.EndpointsCreated, out.Errors)
	}
	want := map[string]struct {
		inScope bool
		excl    string
	}{
		"GET /admin/debug/vars": {false, all.String()},
		"GET /orders/{int}":     {true, ""},
		"POST /orders/{int}":    {false, writes.String()},
		"GET /catalog":          {true, ""},
	}
	rows, err := h.db.Query(`SELECT method || ' ' || path_template, in_scope, COALESCE(exclusion_id::text, '')
		FROM web_endpoints WHERE tenant_id = $1`, h.tenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var key, excl string
		var in bool
		if err := rows.Scan(&key, &in, &excl); err != nil {
			t.Fatal(err)
		}
		n++
		w, ok := want[key]
		if !ok || w.inScope != in || w.excl != excl {
			t.Errorf("%s: in_scope=%v exclusion=%q, want %+v", key, in, excl, w)
		}
	}
	if err := rows.Err(); err != nil || n != 4 {
		t.Fatalf("rows %d, err %v", n, err)
	}
}

// Endpoints a crawl found under a URL exclusion are recorded the same way.
func TestIngest_WebEndpointsUnderAURLExclusion_DB(t *testing.T) {
	h, agt := newWebEndpointHarness(t)
	db := &postgres.DB{DB: h.db}
	excl := shared.NewID()
	if _, err := h.db.ExecContext(context.Background(), `INSERT INTO scope_exclusions (id, tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by)
		VALUES ($1, $2, 'url', 'https://shop.url-ex.test/admin/*', 'fragile', 'active', 'a', NOW(), 'c')`, excl.String(), h.tenantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM scope_exclusions WHERE tenant_id = $1`, h.tenantID)
	})
	h.ingest.SetExclusionSource(scopeapp.NewService(postgres.NewScopeTargetRepository(db), postgres.NewScopeExclusionRepository(db),
		postgres.NewAssetRepository(db), logger.NewNop()))
	out, err := h.ingest.Ingest(context.Background(), agt, ingest.Input{Report: &ctis.Report{
		Version: ctis.SchemaVersion, Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Channel: ctis.ChannelScanner},
		Tool: &ctis.Tool{Name: "katana", Techniques: []ctis.Technique{ctis.TechniqueDAST}},
		Endpoints: []ctis.Endpoint{
			{Origin: "https://shop.url-ex.test", Method: "GET", Path: "/admin/users"},
			{Origin: "https://shop.url-ex.test", Method: "POST", Path: "/admin"},
			{Origin: "https://shop.url-ex.test", Method: "GET", Path: "/catalog"},
			{Origin: "https://shop.url-ex.test:8443", Method: "GET", Path: "/admin/users"},
		},
	}})
	if err != nil || out.EndpointsCreated != 4 {
		t.Fatalf("created %d, want 4 (recorded, not dropped); %v", out.EndpointsCreated, err)
	}
	var marked, open int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FILTER (WHERE NOT in_scope AND exclusion_id = $2::uuid AND path_template LIKE '/admin%'),
		count(*) FILTER (WHERE in_scope AND exclusion_id IS NULL) FROM web_endpoints WHERE tenant_id = $1`, h.tenantID, excl.String()).Scan(&marked, &open); err != nil {
		t.Fatal(err)
	}
	if marked != 2 || open != 2 {
		t.Fatalf("%d endpoints marked excluded and %d in scope, want 2 and 2", marked, open)
	}
}
