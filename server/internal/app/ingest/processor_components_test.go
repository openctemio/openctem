package ingest

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

type fakePackageWriter struct {
	snaps   []software.PackageSnapshot
	tenants []shared.ID
	err     error
	// res, when set, is returned instead of one link per package.
	res *software.PackageWriteResult
}

func (f *fakePackageWriter) WritePackages(_ context.Context, tenantID shared.ID, snap software.PackageSnapshot) (software.PackageWriteResult, error) {
	f.tenants = append(f.tenants, tenantID)
	f.snaps = append(f.snaps, snap)
	if f.err != nil {
		return software.PackageWriteResult{}, f.err
	}
	if f.res != nil {
		return *f.res, nil
	}
	return software.PackageWriteResult{Links: len(snap.Packages), Versions: 1}, nil
}

func (f *fakePackageWriter) EnsurePackageVersion(context.Context, shared.ID, software.PURL) (shared.ID, error) {
	return shared.NewID(), nil
}

func TestDependencyNodes(t *testing.T) {
	deps := []ctis.Dependency{
		{ID: "app", Name: "app", Relationship: ctis.DependencyRoot, DependsOn: []string{"express-id"}},
		{ID: "express-id", Name: "express", Version: "4.18.0", PURL: "pkg:npm/express@4.18.0",
			Licenses: []string{"MIT"}, DependsOn: []string{"pkg:npm/debug@2.6.9"}, Locations: []ctis.DependencyLocation{{Path: "package-lock.json"}}},
		{ID: "debug-id", Name: "debug", Version: "2.6.9", PURL: "pkg:npm/debug@2.6.9", Relationship: ctis.DependencyTransitive,
			Properties: ctis.Properties{"dev": true}},
		{Name: "requests", Version: "2.31.0", Relationship: ctis.DependencyDirect},
		{Name: "", Version: "1"},
		{Name: "bad", PURL: "pkg:/nope"},
	}
	nodes, ok := DependencyNodes(deps)
	if ok[0] {
		t.Fatal("the root entry (the project itself) must not become a package")
	}
	if !ok[1] || nodes[1].Relationship != software.RelationshipDirect || nodes[1].Location != "package-lock.json" {
		t.Fatalf("express: %+v", nodes[1])
	}
	if nodes[1].PURL.String() != "pkg:npm/express@4.18.0" || len(nodes[1].Licenses) != 1 {
		t.Fatalf("express identity: %+v", nodes[1])
	}
	if nodes[2].Relationship != software.RelationshipTransitive || nodes[2].Scope != software.ScopeDevelopment {
		t.Fatalf("debug: %+v", nodes[2])
	}
	if !ok[3] || !nodes[3].Synthetic || nodes[3].PURL.Type != "generic" {
		t.Fatalf("requests without a purl (no ecosystem in CTIS 2.0: generic identity): %+v", nodes[3])
	}
	if ok[4] {
		t.Fatal("an entry without a name must be skipped")
	}
	if !ok[5] || nodes[5].PURL.Type != "generic" {
		t.Fatalf("an invalid purl falls back to the name: %+v", nodes[5])
	}
}

func TestComponentProcessor_ProcessBatch_PerAsset(t *testing.T) {
	w := &fakePackageWriter{}
	p := NewComponentProcessor(w, slog.Default())
	tenant := shared.NewID()
	a1, a2 := shared.NewID(), shared.NewID()
	report := &ctis.Report{
		Assets: []ctis.Asset{{ID: "r1", Value: "svc-one"}, {ID: "r2", Value: "svc-two"}},
		Dependencies: []ctis.Dependency{
			{Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21", Locations: []ctis.DependencyLocation{{Path: "svc-one/package-lock.json"}}},
			{Name: "flask", Version: "3.0.0", PURL: "pkg:pypi/flask@3.0.0", Locations: []ctis.DependencyLocation{{Path: "svc-two/requirements.txt"}}},
			{Name: "chalk", Version: "5.0.0", PURL: "pkg:npm/chalk@5.0.0", Locations: []ctis.DependencyLocation{{Path: "svc-one/package-lock.json"}}},
		},
	}
	out := &Output{}
	if err := p.ProcessBatch(context.Background(), tenant, report, map[string]shared.ID{"r1": a1, "r2": a2}, software.ChannelSensor, packageRules{}, out); err != nil {
		t.Fatal(err)
	}
	if len(w.snaps) != 2 {
		t.Fatalf("want one snapshot per asset, got %d", len(w.snaps))
	}
	got := map[shared.ID]int{}
	for i, s := range w.snaps {
		if w.tenants[i] != tenant {
			t.Fatal("snapshot written for another tenant")
		}
		if !s.Replace || s.Channel != software.ChannelSensor {
			t.Fatalf("snapshot %+v", s)
		}
		got[s.AssetID] = len(s.Packages)
	}
	if got[a1] != 2 || got[a2] != 1 {
		t.Fatalf("attribution %v", got)
	}
	if out.DependenciesLinked != 3 {
		t.Fatalf("output %+v", out)
	}
}

func TestComponentProcessor_ProcessBatch_WriteErrorIsReported(t *testing.T) {
	w := &fakePackageWriter{err: errors.New("boom")}
	p := NewComponentProcessor(w, slog.Default())
	out := &Output{}
	report := &ctis.Report{Dependencies: []ctis.Dependency{{Name: "x", Version: "1", PURL: "pkg:npm/x@1"}}}
	if err := p.ProcessBatch(context.Background(), shared.NewID(), report, map[string]shared.ID{"a": shared.NewID()}, software.ChannelCI, packageRules{}, out); err != nil {
		t.Fatal(err)
	}
	if len(out.Errors) != 1 {
		t.Fatalf("errors %v", out.Errors)
	}
}

// A CI upload is a trimmed list and a finding import names only its
// findings' packages: neither may write as a full inventory.
func TestComponentProcessor_ProcessBatch_ModeByChannel(t *testing.T) {
	cases := []struct {
		channel          string
		replace, partial bool
	}{
		{software.ChannelCI, true, true},
		{software.ChannelFindingImport, false, true},
		{software.ChannelSensor, true, false},
		{software.ChannelIntegration, true, false},
	}
	for _, c := range cases {
		w := &fakePackageWriter{}
		p := NewComponentProcessor(w, slog.Default())
		report := &ctis.Report{Dependencies: []ctis.Dependency{{Name: "x", Version: "1", PURL: "pkg:npm/x@1"}}}
		if err := p.ProcessBatch(context.Background(), shared.NewID(), report, map[string]shared.ID{"a": shared.NewID()}, c.channel, packageRules{}, &Output{}); err != nil {
			t.Fatal(err)
		}
		if len(w.snaps) != 1 || w.snaps[0].Replace != c.replace || w.snaps[0].Partial != c.partial {
			t.Errorf("%s: snapshots %+v, want replace=%v partial=%v", c.channel, w.snaps, c.replace, c.partial)
		}
	}
}

func TestComponentProcessor_NoAssetsNoWrite(t *testing.T) {
	w := &fakePackageWriter{}
	p := NewComponentProcessor(w, slog.Default())
	report := &ctis.Report{Dependencies: []ctis.Dependency{{Name: "x", Version: "1", PURL: "pkg:npm/x@1"}}}
	if err := p.ProcessBatch(context.Background(), shared.NewID(), report, nil, software.ChannelCI, packageRules{}, &Output{}); err != nil {
		t.Fatal(err)
	}
	if len(w.snaps) != 0 {
		t.Fatal("packages written without an owning asset")
	}
}

func TestPackageChannel(t *testing.T) {
	cases := []struct {
		sensor bool
		source string
		want   string
	}{
		{true, "", software.ChannelSensor},
		{false, "integration", software.ChannelIntegration},
		{false, "manual", software.ChannelFindingImport},
		{false, "", software.ChannelCI},
	}
	for _, c := range cases {
		if got := PackageChannel(c.sensor, c.source); got != c.want {
			t.Errorf("PackageChannel(%v, %q) = %q, want %q", c.sensor, c.source, got, c.want)
		}
	}
}

type recordingSink struct {
	tenants []shared.ID
	assets  [][]shared.ID
}

func (r *recordingSink) SoftwareChanged(tenantID shared.ID, assetIDs []shared.ID) {
	r.tenants = append(r.tenants, tenantID)
	r.assets = append(r.assets, assetIDs)
}

// A dependency report queues the vulnerability matcher once, for the
// assets whose packages changed; a failed or empty write does not.
func TestComponentProcessor_QueuesMatcherForChangedAssets(t *testing.T) {
	tenant := shared.NewID()
	a1, a2 := shared.NewID(), shared.NewID()
	report := &ctis.Report{
		Assets: []ctis.Asset{{ID: "r1", Value: "svc-one"}, {ID: "r2", Value: "svc-two"}},
		Dependencies: []ctis.Dependency{
			{Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21", Locations: []ctis.DependencyLocation{{Path: "svc-one/package-lock.json"}}},
			{Name: "flask", Version: "3.0.0", PURL: "pkg:pypi/flask@3.0.0", Locations: []ctis.DependencyLocation{{Path: "svc-two/requirements.txt"}}},
		},
	}
	assets := map[string]shared.ID{"r1": a1, "r2": a2}

	sink := &recordingSink{}
	p := NewComponentProcessor(&fakePackageWriter{}, slog.Default())
	p.SetSoftwareChangeSink(sink)
	if err := p.ProcessBatch(context.Background(), tenant, report, assets, software.ChannelSensor, packageRules{}, &Output{}); err != nil {
		t.Fatal(err)
	}
	if len(sink.tenants) != 1 || sink.tenants[0] != tenant || len(sink.assets[0]) != 2 {
		t.Fatalf("queued %v %v, want one call for both assets", sink.tenants, sink.assets)
	}

	for name, w := range map[string]*fakePackageWriter{
		"write failed":    {err: errors.New("boom")},
		"nothing changed": {res: &software.PackageWriteResult{}},
	} {
		sink := &recordingSink{}
		p := NewComponentProcessor(w, slog.Default())
		p.SetSoftwareChangeSink(sink)
		if err := p.ProcessBatch(context.Background(), tenant, report, assets, software.ChannelSensor, packageRules{}, &Output{}); err != nil {
			t.Fatal(err)
		}
		if len(sink.tenants) != 0 {
			t.Fatalf("%s: queued %v", name, sink.assets)
		}
	}
}

// The ingest service's sink reaches dependency reports too, not only
// technology observations.
func TestSetSoftwareChangeSink_WiresDependencyReports(t *testing.T) {
	p := NewComponentProcessor(&fakePackageWriter{}, slog.Default())
	s := &Service{componentProcessor: p}
	sink := &recordingSink{}
	s.SetSoftwareChangeSink(sink)
	if p.sink != sink {
		t.Fatal("dependency reports do not queue the matcher")
	}
}

func TestPackagesChanged(t *testing.T) {
	for _, c := range []struct {
		res  software.PackageWriteResult
		want bool
	}{
		{software.PackageWriteResult{}, false},
		{software.PackageWriteResult{Versions: 2, Products: 1, Edges: 4}, false},
		{software.PackageWriteResult{Links: 1}, true},
		{software.PackageWriteResult{Removed: 1}, true},
		{software.PackageWriteResult{Superseded: 1}, true},
	} {
		if got := PackagesChanged(c.res); got != c.want {
			t.Errorf("%+v: %v", c.res, got)
		}
	}
}

// A dependency that names its asset goes to that asset only. When that
// asset was not persisted, the dependency is skipped, never moved to
// another host (also in a single-asset report).
func TestComponentProcessor_ProcessBatch_AssetRef(t *testing.T) {
	w := &fakePackageWriter{}
	p := NewComponentProcessor(w, slog.Default())
	a1, a2 := shared.NewID(), shared.NewID()
	report := &ctis.Report{
		Assets: []ctis.Asset{{ID: "host-a", Value: "192.0.2.1"}, {ID: "host-b", Value: "192.0.2.2"}, {ID: "host-c", Value: "192.0.2.3"}},
		Dependencies: []ctis.Dependency{
			{Name: "pkga", Version: "1", PURL: "pkg:deb/ubuntu/pkga@1", AssetRef: "host-b"},
			{Name: "pkgb", Version: "1", PURL: "pkg:deb/ubuntu/pkgb@1", AssetRef: "host-a", Locations: []ctis.DependencyLocation{{Path: "192.0.2.2/x"}}},
			{Name: "pkgc", Version: "1", PURL: "pkg:deb/ubuntu/pkgc@1", AssetRef: "host-c"}, // not persisted
		},
	}
	if err := p.ProcessBatch(context.Background(), shared.NewID(), report, map[string]shared.ID{"host-a": a1, "host-b": a2}, software.ChannelFindingImport, packageRules{}, &Output{}); err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID][]string{}
	for _, s := range w.snaps {
		for _, n := range s.Packages {
			got[s.AssetID] = append(got[s.AssetID], n.PURL.Name)
		}
	}
	if len(got) != 2 || len(got[a1]) != 1 || got[a1][0] != "pkgb" || len(got[a2]) != 1 || got[a2][0] != "pkga" {
		t.Fatalf("attribution %v", got)
	}

	w = &fakePackageWriter{}
	p = NewComponentProcessor(w, slog.Default())
	report.Dependencies = report.Dependencies[2:]
	if err := p.ProcessBatch(context.Background(), shared.NewID(), report, map[string]shared.ID{"host-a": a1}, software.ChannelFindingImport, packageRules{}, &Output{}); err != nil {
		t.Fatal(err)
	}
	if len(w.snaps) != 0 {
		t.Fatalf("a package of a host not persisted was moved to another: %+v", w.snaps)
	}
}
