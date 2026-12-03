package ingest

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
)

const feOrigin = "https://blog.example.com"

func feReport(findings ...ctis.Finding) *ctis.Report {
	return &ctis.Report{
		Assets: []ctis.Asset{
			{ID: "origin", Type: ctis.AssetTypeWebOrigin, Value: feOrigin},
			{ID: "host", Type: ctis.AssetTypeDomainName, Value: "blog.example.com"},
		},
		Findings: findings,
	}
}

func feFinding(ref, url string) ctis.Finding {
	return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "t", AssetRef: ref, Web: &ctis.WebLocation{URL: url}}
}

func planned(plan *endpointPlan) []string {
	var out []string
	if plan == nil {
		return out
	}
	for ref, obs := range plan.byOrigin {
		for _, o := range obs {
			out = append(out, ref+" "+o.Method+" "+o.PathTemplate+" "+strings.Join(o.Sources, ","))
		}
	}
	return out
}

// A scanner's finding at a path no endpoint lists adds that path as a dast
// endpoint under the finding's own origin asset; no asset is added.
func TestPlanFindingEndpoints_AddsThePathAFindingProves(t *testing.T) {
	s := &Service{}
	in := feReport(feFinding("origin", feOrigin+"/wp-content/plugins/demo/readme.txt"))
	out := &Output{}
	r, plan := s.planEndpoints(in, TrustedBinding(), out)
	got := planned(plan)
	if len(got) != 1 || got[0] != "origin ANY /wp-content/plugins/demo/readme.txt dast" || out.EndpointsFromFindings != 1 {
		t.Fatalf("planned %v (from findings %d)", got, out.EndpointsFromFindings)
	}
	if len(r.Assets) != len(in.Assets) {
		t.Fatal("a finding's endpoint added an asset")
	}
	if !plan.byOrigin["origin"][0].FromFinding {
		t.Fatal("not marked as taken from a finding")
	}
}

// The location URL counts too (the same choice as the location key).
func TestPlanFindingEndpoints_LocationURL(t *testing.T) {
	s := &Service{}
	f := ctis.Finding{Type: ctis.FindingTypeMisconfiguration, Title: "t", AssetRef: "origin",
		Location: &ctis.FindingLocation{Path: feOrigin + "/server-status"}}
	_, plan := s.planEndpoints(feReport(f), TrustedBinding(), &Output{})
	if got := planned(plan); len(got) != 1 || !strings.Contains(got[0], "/server-status dast") {
		t.Fatalf("planned %v", got)
	}
}

func TestPlanFindingEndpoints_Refusals(t *testing.T) {
	param := feFinding("origin", feOrigin+"/search?q=x")
	param.Web.Parameter = &ctis.WebParameter{Location: ctis.ParamLocationQuery, Name: "q"}
	notFound := feFinding("origin", feOrigin+"/random-404-probe")
	notFound.Web.StatusCode = 404
	for name, tc := range map[string]struct {
		f ctis.Finding
		b Binding
	}{
		"finding on another asset":    {feFinding("host", feOrigin+"/a"), TrustedBinding()},
		"URL of another origin":       {feFinding("origin", "https://other.example.com/a"), TrustedBinding()},
		"parameter finding":           {param, TrustedBinding()},
		"traversal payload":           {feFinding("origin", feOrigin+"/cgi-bin/.%2e/.%2e/etc/passwd"), TrustedBinding()},
		"not found answer":            {notFound, TrustedBinding()},
		"static file":                 {feFinding("origin", feOrigin+"/backup.zip"), TrustedBinding()},
		"no asset ref":                {feFinding("", feOrigin+"/a"), TrustedBinding()},
		"command not covering origin": {feFinding("origin", feOrigin+"/a"), Binding{Kind: BindingCommand, Targets: []string{"https://shop.example.com"}, Tool: "nuclei"}},
		"command without targets":     {feFinding("origin", feOrigin+"/a"), Binding{Kind: BindingCommand, Tool: "nuclei"}},
		// A path discovery job's endpoints need response evidence: its
		// findings must not add endpoints around that rule.
		"path discovery job": {feFinding("origin", feOrigin+"/a"), Binding{Kind: BindingCommand, Targets: []string{feOrigin},
			Tool: "ffuf", Capability: webendpoint.CapabilityEnumerateWebPaths + "@1"}},
	} {
		out := &Output{}
		_, plan := (&Service{}).planEndpoints(feReport(tc.f), tc.b, out)
		if got := planned(plan); len(got) != 0 || out.EndpointsFromFindings != 0 {
			t.Errorf("%s: planned %v", name, got)
		}
	}
	// A command whose targets cover the origin may.
	_, plan := (&Service{}).planEndpoints(feReport(feFinding("origin", feOrigin+"/a")),
		Binding{Kind: BindingCommand, Targets: []string{feOrigin}, Tool: "nuclei", Capability: "scan.dast@1"}, &Output{})
	if got := planned(plan); len(got) != 1 {
		t.Fatalf("covered command planned %v", got)
	}
}

// The report's own endpoint of the same path wins: the finding adds nothing,
// and two findings at one path plan one endpoint.
func TestPlanFindingEndpoints_ReportEndpointWinsAndDedup(t *testing.T) {
	in := feReport(feFinding("origin", feOrigin+"/login"), feFinding("origin", feOrigin+"/login"),
		feFinding("origin", feOrigin+"/debug"), feFinding("origin", feOrigin+"/debug?x=1"))
	in.Endpoints = []ctis.Endpoint{{Origin: feOrigin, Method: "", Path: "/login", Source: ctis.EndpointSourceCrawl}}
	out := &Output{}
	_, plan := (&Service{}).planEndpoints(in, TrustedBinding(), out)
	got := planned(plan)
	if len(got) != 2 || out.EndpointsFromFindings != 1 {
		t.Fatalf("planned %v (from findings %d)", got, out.EndpointsFromFindings)
	}
	for _, g := range got {
		if strings.Contains(g, "/login") && !strings.HasSuffix(g, " crawl") {
			t.Fatalf("the finding overrode the report's endpoint: %v", got)
		}
	}
}

// A report without endpoints or finding URLs plans nothing.
func TestPlanFindingEndpoints_NothingToPlan(t *testing.T) {
	in := feReport(ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "t", AssetRef: "host"})
	r, plan := (&Service{}).planEndpoints(in, TrustedBinding(), &Output{})
	if plan != nil || r != in {
		t.Fatal("planned without endpoints or finding URLs")
	}
}
