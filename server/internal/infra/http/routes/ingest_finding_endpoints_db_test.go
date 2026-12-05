package routes

// A scanner finding at a path no crawl listed records that path as an
// endpoint (source dast) of the finding's own origin, so the path tree never
// shows a folder of findings with nothing to open. The URL is sensor input:
// payload URLs, not-found answers and findings on another asset add nothing,
// a listed endpoint is never changed by a finding, no change event or alert
// is raised, and nothing reaches another tenant.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
)

const fepOrigin = "https://blog.fep.test"

func fepReport(endpoints []ctis.Endpoint, findings ...ctis.Finding) *ctis.Report {
	return &ctis.Report{
		Version:   ctis.SchemaVersion,
		Metadata:  ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Channel: ctis.ChannelScanner},
		Tool:      &ctis.Tool{Name: "nuclei", Techniques: []ctis.Technique{ctis.TechniqueDAST}},
		Assets:    []ctis.Asset{{ID: "origin", Type: ctis.AssetTypeWebOrigin, Value: fepOrigin}, {ID: "host", Type: ctis.AssetTypeDomainName, Value: "blog.fep.test"}},
		Endpoints: endpoints,
		Findings:  findings,
	}
}

func fepFinding(title, ref, url string, status int) ctis.Finding {
	return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: title, Severity: ctis.SeverityMedium, RuleID: title,
		AssetRef: ref, Web: &ctis.WebLocation{URL: url, Method: "GET", StatusCode: status}}
}

func TestIngest_FindingRecordsTheEndpointItProves_DB(t *testing.T) {
	h, agt := newWebEndpointHarness(t)
	ctx := context.Background()
	report := fepReport(nil,
		fepFinding("plugin-a", "origin", fepOrigin+"/wp-content/plugins/plugin-a/readme.txt", 200),
		fepFinding("plugin-a-2", "origin", fepOrigin+"/wp-content/plugins/plugin-a/readme.txt", 0),
		fepFinding("traversal", "origin", fepOrigin+"/cgi-bin/.%2e/.%2e/etc/passwd", 200),
		fepFinding("error-page", "origin", fepOrigin+"/a-random-probe", 404),
		fepFinding("on-host", "host", fepOrigin+"/host-only", 200),
	)
	// The location URL is a web location too.
	report.Findings = append(report.Findings, ctis.Finding{Type: ctis.FindingTypeMisconfiguration, Title: "plugin-b",
		Severity: ctis.SeverityLow, RuleID: "plugin-b", AssetRef: "origin",
		Location: &ctis.FindingLocation{Path: fepOrigin + "/wp-content/plugins/plugin-b/readme.txt?key=SECRETVALUE"}})
	out, err := h.ingest.Ingest(ctx, agt, ingest.Input{Report: report})
	if err != nil {
		t.Fatal(err)
	}
	if out.EndpointsCreated != 2 || out.FindingsCreated != 6 {
		t.Fatalf("endpoints %d findings %d (errors %v)", out.EndpointsCreated, out.FindingsCreated, out.Errors)
	}
	var originID string
	if err := h.db.QueryRowContext(ctx, `SELECT id FROM assets WHERE tenant_id = $1 AND sub_type = 'http'`, h.tenantID).Scan(&originID); err != nil {
		t.Fatal(err)
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoints WHERE tenant_id = $1 AND origin_asset_id = $2 AND sources = '{dast}'
		AND path_template IN ('/wp-content/plugins/plugin-a/readme.txt', '/wp-content/plugins/plugin-b/readme.txt')`, h.tenantID, originID); n != 2 {
		t.Fatalf("dast endpoints = %d, want the two plugin paths", n)
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoints WHERE tenant_id = $1`, h.tenantID); n != 2 {
		t.Fatalf("endpoints = %d: a payload, a not-found answer or another asset's finding added one", n)
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoints e WHERE e.tenant_id = $1 AND row_to_json(e)::text LIKE '%SECRETVALUE%'`, h.tenantID); n != 0 {
		t.Fatal("a query value reached the endpoint")
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoint_params WHERE tenant_id = $1`, h.tenantID); n != 0 {
		t.Fatalf("%d parameter rows for endpoints taken from findings", n)
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoint_events WHERE tenant_id = $1`, h.tenantID); n != 0 {
		t.Fatalf("%d change events for endpoints taken from findings", n)
	}
	// The finding with a web location is linked to the endpoint.
	if n := scalar(t, h.db, `SELECT count(*) FROM finding_web_locations w JOIN findings f ON f.tenant_id = w.tenant_id AND f.id = w.finding_id
		WHERE w.tenant_id = $1 AND f.title LIKE 'plugin-a%' AND w.endpoint_id IS NOT NULL`, h.tenantID); n != 2 {
		t.Fatalf("linked plugin-a findings = %d, want 2", n)
	}

	// The tree: every node with findings lists them, as endpoints or (none
	// recorded) as the findings list, with the default filter in force.
	assertNodesListWhatTheyCount(t, h, originID)
}

// assertNodesListWhatTheyCount walks the tree from the root: for every folder
// that counts N findings, its own level counts N and lists N findings (the
// pane's list), and a folder with endpoints lists them.
func assertNodesListWhatTheyCount(t *testing.T, h *v2Harness, originID string) {
	t.Helper()
	ctx := context.Background()
	repo := postgres.NewWebEndpointRepository(&postgres.DB{DB: h.db})
	tenant, origin := shared.MustIDFromString(h.tenantID), shared.MustIDFromString(originID)
	name, err := repo.OriginName(ctx, tenant, origin)
	if err != nil {
		t.Fatal(err)
	}
	eps, capped, err := repo.OriginEndpoints(ctx, tenant, origin, webendpoint.PathLoadLimit)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := repo.OriginOpenFindings(ctx, tenant, origin, webendpoint.FindingViewer{})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := repo.OriginURLFindings(ctx, tenant, origin, webendpoint.FindingViewer{})
	if err != nil {
		t.Fatal(err)
	}
	level := func(p string) webendpoint.PathLevel {
		return webendpoint.BuildPathLevel(eps, fs, name, capped, webendpoint.PathQuery{Path: p, HideStatic: true, Findings: true, Page: 1, PerPage: 50})
	}
	queue := []string{"/"}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		lvl := level(p)
		for _, f := range lvl.Folders {
			child := level(f.Path)
			_, n := child.FindingsUnder(rows, name)
			if child.Totals.Findings != f.Findings || n != f.Findings {
				t.Errorf("%s: folder counts %d findings, its level %d, its list %d", f.Path, f.Findings, child.Totals.Findings, n)
			}
			if f.Endpoints != child.EndpointTotal {
				t.Errorf("%s: folder counts %d endpoints, its level lists %d", f.Path, f.Endpoints, child.EndpointTotal)
			}
			if f.Findings > 0 && child.EndpointTotal == 0 && n == 0 {
				t.Errorf("%s: %d findings and nothing to open", f.Path, f.Findings)
			}
			queue = append(queue, f.Path)
		}
	}
}

// A finding never changes an endpoint the origin lists: not its status, its
// signature, its last sighting or its sources, and no event is raised.
func TestIngest_FindingNeverChangesAListedEndpoint_DB(t *testing.T) {
	h, agt := newWebEndpointHarness(t)
	ctx := context.Background()
	crawl := []ctis.Endpoint{{Origin: fepOrigin, OriginRef: "origin", Method: "GET", Path: "/login", Source: ctis.EndpointSourceCrawl,
		StatusCode: 200, ContentType: "text/html", Auth: ctis.EndpointAuthNone}}
	if _, err := h.ingest.Ingest(ctx, agt, ingest.Input{Report: fepReport(crawl)}); err != nil {
		t.Fatal(err)
	}
	// Age the row so an ordinary sighting would rewrite it.
	if _, err := h.db.ExecContext(ctx, `UPDATE web_endpoints SET last_seen_at = now() - interval '2 days' WHERE tenant_id = $1`, h.tenantID); err != nil {
		t.Fatal(err)
	}
	before := scalar(t, h.db, `SELECT count(*) FROM web_endpoint_events WHERE tenant_id = $1`, h.tenantID)
	out, err := h.ingest.Ingest(ctx, agt, ingest.Input{Report: fepReport(nil, fepFinding("login-finding", "origin", fepOrigin+"/login", 302))})
	if err != nil {
		t.Fatal(err)
	}
	if out.EndpointsCreated != 0 || out.EndpointsUpdated != 0 {
		t.Fatalf("created %d updated %d", out.EndpointsCreated, out.EndpointsUpdated)
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoints WHERE tenant_id = $1 AND last_status = 200 AND sources = '{crawl}'
		AND last_seen_at < now() - interval '1 day'`, h.tenantID); n != 1 {
		t.Fatal("the finding changed the crawled endpoint")
	}
	if after := scalar(t, h.db, `SELECT count(*) FROM web_endpoint_events WHERE tenant_id = $1`, h.tenantID); after != before {
		t.Fatalf("events %d -> %d", before, after)
	}
	// The finding is still linked to the listed endpoint.
	if n := scalar(t, h.db, `SELECT count(*) FROM finding_web_locations WHERE tenant_id = $1 AND endpoint_id IS NOT NULL`, h.tenantID); n != 1 {
		t.Fatalf("linked findings = %d", n)
	}
}

// Another tenant's origin of the same name gets nothing.
func TestIngest_FindingEndpointStaysInItsTenant_DB(t *testing.T) {
	h, agt := newWebEndpointHarness(t)
	ctx := context.Background()
	tenantB := shared.NewID()
	if _, err := h.db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenantB.String(), "fep-b-"+tenantB.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = h.db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenantB.String()) })
	if _, err := h.db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, exposure, criticality)
		VALUES ($1, $2, $3, 'service', 'http', 'public', 'high')`, shared.NewID().String(), tenantB.String(), fepOrigin); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ingest.Ingest(ctx, agt, ingest.Input{Report: fepReport(nil, fepFinding("x", "origin", fepOrigin+"/admin", 200))}); err != nil {
		t.Fatal(err)
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoints WHERE tenant_id = $1`, tenantB.String()); n != 0 {
		t.Fatal("an endpoint was written for another tenant")
	}
	if n := scalar(t, h.db, `SELECT count(*) FROM web_endpoints WHERE tenant_id = $1`, h.tenantID); n != 1 {
		t.Fatalf("own endpoints = %d", n)
	}
}
