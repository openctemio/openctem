package asset

import (
	"context"
	"strings"
	"testing"
	"time"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	componentdom "github.com/openctemio/openctem/server/pkg/domain/component"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeSBOMStore struct {
	res    software.PackageWriteResult
	writes int
	snap   software.PackageSnapshot
}

func (f *fakeSBOMStore) WritePackages(_ context.Context, _ shared.ID, snap software.PackageSnapshot) (software.PackageWriteResult, error) {
	f.writes++
	f.snap = snap
	return f.res, nil
}
func (f *fakeSBOMStore) EnsurePackageVersion(context.Context, shared.ID, software.PURL) (shared.ID, error) {
	return shared.NewID(), nil
}
func (f *fakeSBOMStore) ListSBOMEntries(context.Context, shared.ID, *shared.ID, *shared.DataScope, int) ([]componentdom.SBOMEntry, error) {
	return nil, nil
}

func (f *fakeSBOMStore) PreviewPackageLists(_ context.Context, _ shared.ID, snap software.PackageSnapshot) (software.OlderPackageLists, error) {
	f.snap = snap
	return f.res.OlderPackageLists, nil
}

type anyAsset struct{}

func (anyAsset) GetByID(context.Context, shared.ID, shared.ID) (*assetdom.Asset, error) {
	return nil, nil
}

type recordingSink struct {
	tenants []shared.ID
	assets  [][]shared.ID
}

func (r *recordingSink) SoftwareChanged(tenantID shared.ID, assetIDs []shared.ID) {
	r.tenants = append(r.tenants, tenantID)
	r.assets = append(r.assets, assetIDs)
}

// An imported SBOM queues the vulnerability matcher for its asset, so its
// packages are matched in minutes; a preview or a write that changed
// nothing does not.
func TestImportSBOM_QueuesMatcher(t *testing.T) {
	tenant, asset := shared.NewID(), shared.NewID()
	cases := []struct {
		name   string
		dryRun bool
		res    software.PackageWriteResult
		queued bool
	}{
		{"written", false, software.PackageWriteResult{Links: 3}, true},
		{"only removed", false, software.PackageWriteResult{Removed: 2}, true},
		{"dry run", true, software.PackageWriteResult{Links: 3}, false},
		{"nothing changed", false, software.PackageWriteResult{}, false},
	}
	for _, c := range cases {
		store := &fakeSBOMStore{res: c.res}
		sink := &recordingSink{}
		svc := NewSBOMImportService(store, anyAsset{}, logger.NewNop())
		svc.SetSoftwareChangeSink(sink)
		if _, err := svc.ImportSBOM(context.Background(), tenant.String(), asset.String(), strings.NewReader(cdxSample), c.dryRun); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := len(sink.tenants) == 1; got != c.queued {
			t.Fatalf("%s: queued %v, want %v", c.name, got, c.queued)
		}
		if c.queued && (sink.tenants[0] != tenant || len(sink.assets[0]) != 1 || sink.assets[0][0] != asset) {
			t.Fatalf("%s: queued %v %v", c.name, sink.tenants, sink.assets)
		}
	}
}

// The time and the completeness a document states reach the package writer and
// the result; a document without them says so.
func TestImportSBOM_StatedTimeAndCompleteness(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	const parts = `"components":[{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0"}]`
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	cases := []struct {
		name, doc string
		at        time.Time
		complete  bool
	}{
		{"both", `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"2026-03-04T05:06:07Z","component":{"bom-ref":"root","type":"application","name":"app"}},
			"compositions":[{"aggregate":"complete","assemblies":["root"]}],` + parts + `}`, at, true},
		{"nothing stated", `{"bomFormat":"CycloneDX","specVersion":"1.5",` + parts + `}`, time.Time{}, false},
		{"dated in the future", `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"` + future + `"},` + parts + `}`, time.Time{}, false},
	}
	for _, c := range cases {
		store := &fakeSBOMStore{}
		svc := NewSBOMImportService(store, anyAsset{}, logger.NewNop())
		res, err := svc.ImportSBOM(context.Background(), shared.NewID().String(), shared.NewID().String(), strings.NewReader(c.doc), false)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !store.snap.ObservedAt.Equal(c.at) || store.snap.Complete != c.complete {
			t.Errorf("%s: written with %v, complete %v", c.name, store.snap.ObservedAt, store.snap.Complete)
		}
		if res.Complete != c.complete || (res.ObservedAt == nil) != c.at.IsZero() || (res.ObservedAt != nil && !res.ObservedAt.Equal(c.at)) {
			t.Errorf("%s: result says %v, complete %v", c.name, res.ObservedAt, res.Complete)
		}
	}
}

// A person reads that the list is older before anything is written, and the
// import says it again.
func TestImportSBOM_OlderListIsSaidInThePreview(t *testing.T) {
	const doc = `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"2026-03-04T05:06:07Z"},
		"components":[{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0"}]}`
	known := time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC)
	for _, dryRun := range []bool{true, false} {
		store := &fakeSBOMStore{res: software.PackageWriteResult{OlderPackageLists: software.OlderPackageLists{
			OlderLists: 1, OlderPackages: 1, KnownListAt: &known}}}
		svc := NewSBOMImportService(store, anyAsset{}, logger.NewNop())
		res, err := svc.ImportSBOM(context.Background(), shared.NewID().String(), shared.NewID().String(), strings.NewReader(doc), dryRun)
		if err != nil {
			t.Fatal(err)
		}
		if dryRun != (store.writes == 0) {
			t.Fatalf("dry run %v: %d writes", dryRun, store.writes)
		}
		if res.Older == nil || res.Older.OlderLists != 1 || !res.Older.KnownListAt.Equal(known) || store.snap.ObservedAt.IsZero() {
			t.Fatalf("dry run %v: older %+v, asked with %v", dryRun, res.Older, store.snap.ObservedAt)
		}
	}
}
