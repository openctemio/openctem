package ingest

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestSoftwareObservations(t *testing.T) {
	a := &ctis.Asset{
		ID:   "a1",
		Type: ctis.AssetTypeWebOrigin,
		Technologies: []ctis.Technology{
			{Name: "WordPress", Version: "6.1.1", Confidence: 90},
			{Name: "nginx", CPE: "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"},
			{Name: "HSTS", Categories: []string{"Security"}},
			{Name: "Acme Pages", Version: "3", Categories: []string{"PaaS"}},
			// A product with a version is a component, and so is a public
			// product the curated list knows with its version hidden; a CDN,
			// a hosting platform, a security header or a private bare name is
			// not.
			{Name: "PHP", Version: "7.4.3"},
			{Name: "Cloudflare"},
			{Name: "jQuery"},
			{Name: "Acme Widget"},
		},
		Technical:     &ctis.AssetTechnical{HTTP: &ctis.HTTPTechnical{WebServer: "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips"}},
		IdentityHints: &ctis.IdentityHints{OSCPE: "cpe:/o:canonical:ubuntu_linux:20.04"},
		// properties carry no meaning: these add no components.
		Properties: ctis.Properties{"technologies": []any{"Redis:7.0.0"}, "server": "lighttpd/1.4.55"},
	}
	got := softwareObservations(a)
	type row struct{ name, version, cpe, source, location string }
	var rows []row
	for _, o := range got {
		rows = append(rows, row{o.Name, o.Version, o.CPE, o.Source, o.Location})
	}
	want := []row{
		{"WordPress", "6.1.1", "", software.SourceTechnology, ""},
		{"nginx", "", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", software.SourceTechnology, ""},
		{"PHP", "7.4.3", "", software.SourceTechnology, ""},
		{"jQuery", "", "", software.SourceTechnology, ""},
		{"Apache", "2.4.6 (CentOS)", "", software.SourceService, ""},
		{"OpenSSL", "1.0.2k-fips", "", software.SourceService, ""},
		{"Ubuntu", "20.04", "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*", software.SourceOS, ""},
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d observations: %+v", len(rows), rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("observation %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
	if got[0].ToolConfidence != 90 {
		t.Errorf("tool confidence lost")
	}
}

// A Server header that names a curated product without its version links the
// product with no version; a bare private name or a generic word does not.
func TestSoftwareObservations_VersionHiddenServerHeader(t *testing.T) {
	cases := map[string]int{"nginx": 1, " NGINX ": 1, "Acme Server": 0, "cloudflare": 0, "nginx/1.25.3": 1}
	for header, want := range cases {
		a := &ctis.Asset{ID: "a1", Type: ctis.AssetTypeWebOrigin,
			Technical: &ctis.AssetTechnical{HTTP: &ctis.HTTPTechnical{WebServer: header}}}
		got := softwareObservations(a)
		if len(got) != want {
			t.Fatalf("%q: got %d observations %+v, want %d", header, len(got), got, want)
		}
		if want == 1 && header != "nginx/1.25.3" && (got[0].Version != "" || got[0].Source != software.SourceService) {
			t.Fatalf("%q: unexpected %+v", header, got[0])
		}
	}
}

// A service asset of an open port names its product from its banner or from
// its product and version.
func TestSoftwareObservations_ServiceAssets(t *testing.T) {
	banner := &ctis.Asset{Type: ctis.AssetTypeService, Value: "203.0.113.5:22/tcp", Technical: &ctis.AssetTechnical{Service: &ctis.ServiceTechnical{
		Port: 22, Transport: ctis.TransportTCP, Banner: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"}}}
	got := softwareObservations(banner)
	if len(got) != 1 || got[0].Name != "OpenSSH" || got[0].Version != "8.2p1 Ubuntu-4ubuntu0.5" || got[0].Source != software.SourceOpenPort || got[0].Location != "tcp/22" {
		t.Fatalf("banner: %+v", got)
	}
	product := &ctis.Asset{Type: ctis.AssetTypeService, Value: "203.0.113.5:3306/tcp", Technical: &ctis.AssetTechnical{Service: &ctis.ServiceTechnical{
		Port: 3306, Transport: ctis.TransportTCP, Product: "MySQL", Version: "5.7.33"}}}
	got = softwareObservations(product)
	if len(got) != 1 || got[0].Name != "MySQL" || got[0].Version != "5.7.33" || got[0].Location != "tcp/3306" {
		t.Fatalf("product: %+v", got)
	}
	// A bare version with a generic app protocol parses to nothing usable.
	bare := &ctis.Asset{Type: ctis.AssetTypeService, Value: "203.0.113.5:22/tcp", Technical: &ctis.AssetTechnical{Service: &ctis.ServiceTechnical{
		Port: 22, Transport: ctis.TransportTCP, AppProtocol: "ssh", Version: "8.2p1"}}}
	for _, o := range softwareObservations(bare) {
		if _, ok := software.Parse(o); ok {
			t.Fatal("generic service name became a product")
		}
	}
	// properties.service / properties.version carry no meaning.
	legacy := &ctis.Asset{Type: ctis.AssetTypeService, Properties: ctis.Properties{"service": "ssh", "version": "OpenSSH 8.2p1"}}
	if got := softwareObservations(legacy); len(got) != 0 {
		t.Fatalf("properties gave observations: %+v", got)
	}
}

// fakeSoftwareRepo records what ingest writes.
type fakeSoftwareRepo struct {
	resolved []software.Identity
	links    []software.Link
	curated  int
}

func (f *fakeSoftwareRepo) EnsureCurated(context.Context, []software.Curated) error {
	f.curated++
	return nil
}

func (f *fakeSoftwareRepo) Resolve(_ context.Context, _ shared.ID, ids []software.Identity) (map[software.Identity]software.ProductRef, error) {
	out := map[software.Identity]software.ProductRef{}
	for _, id := range ids {
		f.resolved = append(f.resolved, id)
		out[id] = software.ProductRef{ID: shared.NewID(), Global: id.Name == "nginx"}
	}
	return out, nil
}

func (f *fakeSoftwareRepo) EnsureVersion(context.Context, shared.ID, software.ProductRef, software.VersionKey) (shared.ID, error) {
	return shared.NewID(), nil
}

func (f *fakeSoftwareRepo) UpsertLinks(_ context.Context, _ shared.ID, links []software.Link) (software.LinkResult, error) {
	f.links = append(f.links, links...)
	ids := make([]shared.ID, 0, len(links))
	for _, l := range links {
		ids = append(ids, l.AssetID)
	}
	return software.LinkResult{Inserted: len(links), ChangedAssets: ids}, nil
}

type fakeSink struct{ assets []shared.ID }

func (f *fakeSink) SoftwareChanged(_ shared.ID, ids []shared.ID) { f.assets = append(f.assets, ids...) }

// Only assets the report may write get software; the curated list is
// written once; the matcher hears about changed assets.
func TestRecordSoftware_ScopeAndSink(t *testing.T) {
	repo := &fakeSoftwareRepo{}
	sink := &fakeSink{}
	s := &Service{logger: logger.NewNop()}
	s.SetSoftwareRepository(repo)
	s.SetSoftwareChangeSink(sink)

	allowed, denied := shared.NewID(), shared.NewID()
	report := &ctis.Report{Assets: []ctis.Asset{
		{ID: "a", Technologies: []ctis.Technology{{Name: "nginx", Version: "1.18.0"}}},
		{ID: "b", Technologies: []ctis.Technology{{Name: "nginx", Version: "1.20.0"}}},
		{ID: "c", Technologies: []ctis.Technology{{Name: "nginx", Version: "1.22.0"}}}, // not in the map
	}}
	scope := &alterScope{allowed: map[shared.ID]bool{allowed: true}}
	s.recordSoftware(context.Background(), shared.NewID(), scope, report, map[string]shared.ID{"a": allowed, "b": denied}, nil, time.Time{})
	s.recordSoftware(context.Background(), shared.NewID(), scope, report, map[string]shared.ID{"a": allowed, "b": denied}, nil, time.Time{})

	if repo.curated != 1 {
		t.Errorf("curated written %d times", repo.curated)
	}
	if len(repo.links) != 2 || repo.links[0].AssetID != allowed || repo.links[1].AssetID != allowed {
		t.Fatalf("links: %+v", repo.links)
	}
	if repo.links[0].Confidence != software.ConfidenceCuratedName {
		t.Errorf("confidence %d", repo.links[0].Confidence)
	}
	if len(sink.assets) != 2 || sink.assets[0] != allowed {
		t.Errorf("sink: %+v", sink.assets)
	}
}

func TestRecordSoftware_Caps(t *testing.T) {
	repo := &fakeSoftwareRepo{}
	s := &Service{logger: logger.NewNop()}
	s.SetSoftwareRepository(repo)
	techs := make([]ctis.Technology, 0, 300)
	for i := 0; i < 300; i++ {
		techs = append(techs, ctis.Technology{Name: "product" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Version: "1.0.0"})
	}
	assetMap := map[string]shared.ID{}
	report := &ctis.Report{}
	for i := 0; i < 30; i++ {
		ref := "asset" + string(rune('a'+i))
		report.Assets = append(report.Assets, ctis.Asset{ID: ref, Technologies: techs})
		assetMap[ref] = shared.NewID()
	}
	s.recordSoftware(context.Background(), shared.NewID(), &alterScope{all: true}, report, assetMap, nil, time.Time{})
	per := map[shared.ID]int{}
	for _, l := range repo.links {
		per[l.AssetID]++
	}
	counts := make([]int, 0, len(per))
	for _, n := range per {
		counts = append(counts, n)
	}
	sort.Ints(counts)
	if len(repo.links) != maxSoftwarePerReport || counts[len(counts)-1] != maxSoftwarePerAsset {
		t.Fatalf("links %d, max per asset %d", len(repo.links), counts[len(counts)-1])
	}
}

func (f *fakeSoftwareRepo) KnownVersions(context.Context, shared.ID, []shared.ID) ([]software.KnownVersion, error) {
	return nil, nil
}

func (f *fakeSoftwareRepo) ListAssetLinks(context.Context, shared.ID, shared.ID) ([]software.AssetLink, error) {
	return nil, nil
}
