package programfeed

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/openctem/server/internal/app/feedpin/feedpintest"
)

// newNetImporter reads the signed stream from the server's latest release.
func newNetImporter(t *testing.T, srv *feedpintest.Server, k feedKeys, at time.Time) (*Importer, *memStore) {
	t.Helper()
	store := newMemStore()
	imp := NewImporter(DirSource(""), &memCatalog{}, &memSubs{}, k.rootID, nil).
		WithChunks(store, Transfer{URLs: []string{srv.LatestURL()}, Client: srv.Client(), CacheDir: t.TempDir()})
	imp.now = func() time.Time { return at.Add(time.Minute) }
	return imp, store
}

// A release published while an import runs moves "latest"; the import
// still completes from the release its pointer named, never mixing files of
// two releases.
func TestV2ReleaseMovesDuringImport(t *testing.T) {
	ctx := context.Background()
	k, at := newFeedKeys(t), time.Now().UTC().Truncate(time.Second)
	rel1 := writeV2(t, k, at, v2Opts{seq: 1, programs: ids("a", 20)})
	rel2 := writeV2(t, k, at, v2Opts{seq: 2, programs: ids("b", 20)})
	for name, moveAt := range map[string]func(name string) bool{
		"after the pointer": func(name string) bool { return name == bundle.ManifestFile(bundle.KindSnapshot) },
		"between chunks":    func(name string) bool { return strings.HasPrefix(name, "sha256-") },
	} {
		t.Run(name, func(t *testing.T) {
			srv := feedpintest.New(t)
			srv.Publish("v1-1", rel1)
			moved := false
			srv.Before = func(s *feedpintest.Server, _, name string) {
				if !moved && moveAt(name) {
					moved = true
					s.Publish("v1-2", rel2)
				}
			}
			imp, store := newNetImporter(t, srv, k, at)
			res, err := imp.Import(ctx)
			if err != nil {
				t.Fatalf("import failed when latest moved: %v", err)
			}
			if !moved || res.Sequence != 1 || store.cp.Applied != 1 || len(store.programs) != 20 {
				t.Fatalf("moved %v, result %+v, checkpoint %+v, %d programs", moved, res, store.cp, len(store.programs))
			}
			for _, p := range srv.Requests() {
				if strings.Contains(p, "/sha256-") && !strings.HasPrefix(p, "/releases/download/v1-1/") {
					t.Fatalf("chunk read outside the pinned release: %s", p)
				}
			}
			// The next run takes the new release.
			res, err = imp.Import(ctx)
			if err != nil || res.Sequence != 2 || store.cp.Applied != 2 {
				t.Fatalf("next run: %+v %v", res, err)
			}
		})
	}
}

// The release the pointer names is gone (retention, or a host that tags
// releases otherwise): the run falls back to "latest", as before.
func TestV2PinnedReleaseMissingFallsBackToLatest(t *testing.T) {
	ctx := context.Background()
	k, at := newFeedKeys(t), time.Now().UTC().Truncate(time.Second)
	srv := feedpintest.New(t)
	srv.Publish("not-v1-3", writeV2(t, k, at, v2Opts{seq: 3, programs: ids("c", 10)}))
	imp, store := newNetImporter(t, srv, k, at)
	res, err := imp.Import(ctx)
	if err != nil || res.Sequence != 3 || len(store.programs) != 10 {
		t.Fatalf("fallback: %+v %v", res, err)
	}
}

// Pinning chooses only where files come from: a pointer on "latest" that
// names a release signed by other keys is refused, nothing applied.
func TestV2PinnedReleaseStillVerified(t *testing.T) {
	ctx := context.Background()
	k, at := newFeedKeys(t), time.Now().UTC().Truncate(time.Second)
	srv := feedpintest.New(t)
	srv.Publish("v1-7", writeV2(t, newFeedKeys(t), at, v2Opts{seq: 7, programs: ids("x", 5)}))
	imp, store := newNetImporter(t, srv, k, at)
	if _, err := imp.Import(ctx); err == nil || store.calls != 0 || store.cp.Applied != 0 {
		t.Fatalf("foreign release accepted: %v (%d chunks applied)", err, store.calls)
	}
}
