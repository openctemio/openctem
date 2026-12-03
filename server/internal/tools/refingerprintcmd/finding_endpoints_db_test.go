package refingerprintcmd

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const febOrigin = "https://blog.feb.test"

// febReport is a scan stored before ingest recorded the endpoints findings
// prove: two plugin paths, a payload URL, a not-found answer and a finding
// on the host asset.
func febReport() *ctis.Report {
	f := func(title, ref, url string, status int) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: title, Severity: ctis.SeverityMedium, RuleID: title,
			AssetRef: ref, Web: &ctis.WebLocation{URL: url, Method: "GET", StatusCode: status}}
	}
	return &ctis.Report{
		Version:  ctis.SchemaVersion,
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Channel: ctis.ChannelScanner},
		Tool:     &ctis.Tool{Name: "nuclei", Techniques: []ctis.Technique{ctis.TechniqueDAST}},
		Assets: []ctis.Asset{{ID: "origin", Type: ctis.AssetTypeWebOrigin, Value: febOrigin},
			{ID: "host", Type: ctis.AssetTypeDomainName, Value: "blog.feb.test"}},
		Findings: []ctis.Finding{
			f("plugin-a", "origin", febOrigin+"/wp-content/plugins/plugin-a/readme.txt", 200),
			{Type: ctis.FindingTypeMisconfiguration, Title: "plugin-b", Severity: ctis.SeverityLow, RuleID: "plugin-b",
				AssetRef: "origin", Location: &ctis.FindingLocation{Path: febOrigin + "/wp-content/plugins/plugin-b/readme.txt"}},
			f("traversal", "origin", febOrigin+"/cgi-bin/.%2e/.%2e/etc/passwd", 200),
			f("error-page", "origin", febOrigin+"/a-random-probe", 404),
			f("on-host", "host", febOrigin+"/host-only", 200),
		},
	}
}

// Stored open findings get the endpoints they prove, exactly as ingest now
// records them: source dast, only on the finding's own http service, no
// payload or not-found path, the finding linked, no change event; a dry run
// writes nothing, a second run adds nothing, another tenant is untouched.
func TestFindingEndpoints_BackfillsStoredFindings_DB(t *testing.T) {
	e := newInfoEnv(t)
	ctx := context.Background()
	a, b := e.tenant(false), e.tenant(false)
	for _, tn := range []shared.ID{a, b} {
		agt := &sensor.Sensor{TenantID: &tn, Status: sensor.SensorStatusActive}
		// e.plain has no web endpoint store: the state before this change.
		if _, err := e.plain.Ingest(ctx, agt, ingest.Input{Report: febReport()}); err != nil {
			t.Fatal(err)
		}
		e.exec(`DELETE FROM web_endpoints WHERE tenant_id = $1`, tn.String())
	}
	repo := postgres.NewWebEndpointRepository(e.pdb)
	rules := scopeapp.NewService(nil, postgres.NewScopeExclusionRepository(e.pdb), nil, logger.NewNop())
	links := postgres.NewFindingRepository(e.pdb)

	dry, err := FindingEndpointsTenant(ctx, repo, rules, links, a, false, 2)
	if err != nil {
		t.Fatal(err)
	}
	// on-host is on a domain asset: not a candidate (the tree of the http
	// service does not count it).
	if dry.Scanned != 4 || dry.Endpoints != 2 || dry.New != 2 || dry.Linked != 1 ||
		dry.Refused["payload"] != 1 || dry.Refused["not_proven"] != 1 {
		t.Fatalf("dry run %+v", dry)
	}
	if n := e.count(`SELECT count(*) FROM web_endpoints WHERE tenant_id = $1`, a.String()); n != 0 {
		t.Fatal("a dry run wrote endpoints")
	}

	rep, err := FindingEndpointsTenant(ctx, repo, rules, links, a, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if rep.New != 2 || rep.Linked != 1 || rep.OverCap != 0 {
		t.Fatalf("apply %+v", rep)
	}
	if n := e.count(`SELECT count(*) FROM web_endpoints e JOIN assets s ON s.tenant_id = e.tenant_id AND s.id = e.origin_asset_id
		WHERE e.tenant_id = $1 AND e.sources = '{dast}' AND s.sub_type = 'http'
		AND e.path_template IN ('/wp-content/plugins/plugin-a/readme.txt', '/wp-content/plugins/plugin-b/readme.txt')`, a.String()); n != 2 {
		t.Fatalf("dast endpoints = %d, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM web_endpoints WHERE tenant_id = $1`, a.String()); n != 2 {
		t.Fatalf("endpoints = %d, want only the two plugin paths", n)
	}
	if n := e.count(`SELECT count(*) FROM finding_web_locations w JOIN findings f ON f.tenant_id = w.tenant_id AND f.id = w.finding_id
		WHERE w.tenant_id = $1 AND f.title = 'plugin-a' AND w.endpoint_id IS NOT NULL`, a.String()); n != 1 {
		t.Fatal("plugin-a is not linked to its endpoint")
	}
	if n := e.count(`SELECT count(*) FROM web_endpoint_events WHERE tenant_id = $1`, a.String()); n != 0 {
		t.Fatalf("%d change events", n)
	}
	if n := e.count(`SELECT count(*) FROM web_endpoints WHERE tenant_id = $1`, b.String()); n != 0 {
		t.Fatal("another tenant was changed")
	}

	again, err := FindingEndpointsTenant(ctx, repo, rules, links, a, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if again.New != 0 || again.Linked != 0 {
		t.Fatalf("second run %+v", again)
	}
	e.exec(`DELETE FROM web_endpoints WHERE tenant_id = $1`, a.String())
}
