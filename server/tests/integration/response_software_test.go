package integration

// Software a finding's own responses name (docs/architecture/
// asset-technologies.md, "Software seen in finding responses"), through the
// real ingest: a version the asset already has is restored, nothing new is
// ever recorded, and nothing crosses tenants.

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type responseRig struct {
	*setRig
	queued *queuedTenants
}

// queuedTenants is the version matcher's queue, as ingest fills it.
type queuedTenants []shared.ID

func (q *queuedTenants) SoftwareChanged(tenantID shared.ID, _ []shared.ID) { *q = append(*q, tenantID) }

func newResponseRig(t *testing.T) (responseRig, v2Tenant) {
	t.Helper()
	g := newTechRig(t)
	g.tn = g.r.newTenant("httpx", "nuclei")
	queued := &queuedTenants{}
	g.r.svc.SetSoftwareChangeSink(queued)
	return responseRig{g, queued}, g.r.newTenant("httpx", "nuclei")
}

// scan ingests a template scan of the origin with one finding whose exchange
// is url answered by status with headers.
func (g responseRig) scan(tn v2Tenant, at time.Time, origin, url string, status int, headers ...string) {
	g.t.Helper()
	var hdr []ctis.EvidenceHeader
	for i := 0; i+1 < len(headers); i += 2 {
		hdr = append(hdr, ctis.EvidenceHeader{Name: headers[i], Value: headers[i+1]})
	}
	tid := tn.tenant
	agt := &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
	cmd := shared.NewID()
	rep := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: at},
		Assets:   []ctis.Asset{{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: origin}},
		Findings: []ctis.Finding{{
			Type: ctis.FindingTypeVulnerability, Title: "Exposed feed", Severity: ctis.SeverityInfo,
			RuleID: "exposed-feed", AssetRef: "d",
			EvidenceItems: []ctis.EvidenceItem{{Kind: "http_exchange", Version: 1, HTTP: &ctis.EvidenceHTTP{
				Request:  &ctis.EvidenceRequest{Method: "GET", URL: url},
				Response: &ctis.EvidenceResponse{Status: status, Headers: hdr},
			}}},
		}},
	}
	out, err := g.r.svc.Ingest(context.Background(), agt, ingest.Input{Report: rep,
		Options: ingest.Options{Binding: ingest.Binding{Kind: ingest.BindingCommand, CommandID: &cmd,
			Targets: []string{origin}, Tool: "nuclei"}}})
	if err != nil || len(out.Errors) > 0 {
		g.t.Fatalf("ingest: %v %+v", err, out)
	}
}

func (g responseRig) probe(tn v2Tenant, at time.Time, origin string, techs ...any) {
	g.t.Helper()
	g.send(tn, "httpx", at, "", ctis.Asset{ID: "d", Type: ctis.AssetTypeWebOrigin, Value: origin,
		Technologies: techsOf(techs...), Technical: pageRead()})
}

// software is the tenant's links of the origin as "product version", with
// " gone" when ended.
func (g responseRig) software(tn v2Tenant, origin string) []string {
	g.t.Helper()
	rows, err := g.r.db.QueryContext(context.Background(), `
		SELECT lower(p.name) || ' ' || v.raw || CASE WHEN s.gone_at IS NULL THEN '' ELSE ' gone' END
		  FROM asset_software s JOIN software_products p ON p.id = s.product_id
		  JOIN software_versions v ON v.id = s.software_version_id
		 WHERE s.tenant_id = $1 AND s.asset_id = $2 ORDER BY 1`, tn.tenant.String(), g.assetID(tn, origin).String())
	if err != nil {
		g.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			g.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		g.t.Fatal(err)
	}
	return out
}

func wantSoftware(t *testing.T, step string, got []string, want ...string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s: software = %q, want %q", step, got, want)
	}
}

// A response of the asset restores the exact version the asset had, queues
// the version matcher and opens no second finding.
func TestResponseSoftware_RestoresKnownVersion(t *testing.T) {
	g, _ := newResponseRig(t)
	ctx := context.Background()
	const origin = "https://restore.resp.example.com"
	now := time.Now().UTC()

	g.probe(g.tn, now.Add(-4*time.Hour), origin, "nginx", "PHP:7.4.33")
	g.probe(g.tn, now.Add(-3*time.Hour), origin, "nginx")
	wantSoftware(t, "after the probe without PHP", g.software(g.tn, origin), "nginx ", "php 7.4.33 gone")

	// A report made before the link ended restores nothing.
	g.scan(g.tn, now.Add(-210*time.Minute), origin, origin+"/feed/", 200, "X-Powered-By", "PHP/7.4.33")
	wantSoftware(t, "an older report", g.software(g.tn, origin), "nginx ", "php 7.4.33 gone")

	*g.queued = nil
	g.scan(g.tn, now.Add(-2*time.Hour), origin, origin+"/feed/", 200, "X-Powered-By", "PHP/7.4.33")
	wantSoftware(t, "the response states PHP", g.software(g.tn, origin), "nginx ", "php 7.4.33")
	if p := g.technologies(g.tn, origin)["php"]; !p.InSet || p.Version != "7.4.33" {
		t.Fatalf("PHP technology not back: %+v", p)
	}
	if !slices.Contains(*g.queued, g.tn.tenant) {
		t.Fatalf("the matcher was not queued: %v", *g.queued)
	}
	var findings int
	if err := g.r.db.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE tenant_id = $1`,
		g.tn.tenant.String()).Scan(&findings); err != nil || findings != 1 {
		t.Fatalf("findings = %d, want the one reported twice: %v", findings, err)
	}
}

// The response text comes from the scanned system: it records no product or
// version the asset does not have, reaches no other host's answer and no
// other tenant.
func TestResponseSoftware_AddsNothing(t *testing.T) {
	g, other := newResponseRig(t)
	const origin = "https://fake.resp.example.com"
	now := time.Now().UTC()
	feed := origin + "/feed/"

	g.probe(g.tn, now.Add(-5*time.Hour), origin, "nginx", "PHP:7.4.33")
	g.probe(g.tn, now.Add(-4*time.Hour), origin, "nginx", "PHP:8.3.0")
	before := g.software(g.tn, origin)

	// A version the asset never had, and the one it moved away from.
	g.scan(g.tn, now.Add(-3*time.Hour), origin, feed, 200, "X-Powered-By", "PHP/5.3.0", "Server", "Apache/2.4.49")
	g.scan(g.tn, now.Add(-2*time.Hour), origin, feed, 200, "X-Powered-By", "PHP/7.4.33")
	wantSoftware(t, "unknown and superseded versions", g.software(g.tn, origin), before...)

	// The other tenant has the same address with PHP ended.
	g.probe(other, now.Add(-5*time.Hour), origin, "nginx", "PHP:8.3.0")
	g.probe(other, now.Add(-4*time.Hour), origin, "nginx")
	g.probe(g.tn, now.Add(-90*time.Minute), origin, "nginx")
	ended := g.software(g.tn, origin)
	// Another host's answer restores nothing.
	g.scan(g.tn, now.Add(-time.Hour), origin, "https://other.resp.example.com/", 200, "X-Powered-By", "PHP/8.3.0")
	wantSoftware(t, "another host", g.software(g.tn, origin), ended...)
	g.scan(g.tn, now.Add(-30*time.Minute), origin, feed, 200, "X-Powered-By", "PHP/8.3.0")
	wantSoftware(t, "the other tenant", g.software(other, origin), "nginx ", "php 8.3.0 gone")
}

// The HTTP probe reads the root page only: what a response elsewhere on the
// origin stated is a second source, so the probe's silence ends nothing.
func TestResponseSoftware_ProbeSilenceAfterAResponse(t *testing.T) {
	g, _ := newResponseRig(t)
	const origin = "https://feed.resp.example.com"
	now := time.Now().UTC()

	g.probe(g.tn, now.Add(-4*time.Hour), origin, "nginx", "PHP:7.4.33")
	g.scan(g.tn, now.Add(-3*time.Hour), origin, origin+"/feed/", 200, "X-Powered-By", "PHP/7.4.33")
	g.probe(g.tn, now.Add(-2*time.Hour), origin, "nginx")
	wantSoftware(t, "the probe of the root", g.software(g.tn, origin), "nginx ", "php 7.4.33")
}
