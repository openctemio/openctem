package vulnfeed

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/openctem/server/internal/app/feedpin/feedpintest"
	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
	"github.com/openctemio/openctem/server/pkg/feedsign"
	"github.com/openctemio/openctem/server/pkg/jobsign"
	"github.com/openctemio/openctem/server/pkg/vulnbundle"
)

// memChunks is a ChunkStore in memory.
type memChunks struct {
	cp   bundle.State
	cves map[string]uint64 // id -> sequence
}

type memCheckpoint struct{ s *memChunks }

func (c memCheckpoint) Load(context.Context) (bundle.State, error) { return c.s.cp, nil }
func (c memCheckpoint) Save(_ context.Context, st bundle.State) error {
	c.s.cp = st
	return nil
}

func (s *memChunks) FeedCheckpoint() bundle.Checkpoint { return memCheckpoint{s} }
func (s *memChunks) SkipFeedChunk(context.Context, cvecorpus.ChunkRef, uint64, bundle.State) (bool, error) {
	return false, nil
}
func (s *memChunks) ApplyFeedChunk(_ context.Context, c cvecorpus.Chunk, next bundle.State) (cvecorpus.PageResult, error) {
	for _, v := range c.CVEs {
		s.cves[v.ID] = c.Sequence
	}
	s.cp = next
	return cvecorpus.PageResult{Upserted: len(c.CVEs)}, nil
}
func (s *memChunks) FinishFeedBundle(_ context.Context, _ cvecorpus.Finish, done bundle.State) (cvecorpus.FinishResult, error) {
	s.cp = done
	return cvecorpus.FinishResult{}, nil
}

type pinKeys struct {
	root, online ed25519.PrivateKey
	rootID       string
}

func newPinKeys(t *testing.T) pinKeys {
	t.Helper()
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	_, online, _ := ed25519.GenerateKey(rand.Reader)
	return pinKeys{root: root, online: online, rootID: jobsign.KeyID(root.Public().(ed25519.PublicKey))}
}

// writeRelease writes a signed v2 release of n vulnerabilities of one
// year, one per chunk.
func writeRelease(t *testing.T, k pinKeys, at time.Time, seq uint64, year, n int) string {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	w, err := bundle.NewWriter(dir, bundle.WriterOptions{Feed: FeedV2, Sequence: seq, Kind: bundle.KindSnapshot, TargetRecords: 4, MaxRecords: 1})
	must(err)
	must(w.Stream(streamProducts))
	must(w.Stream(streamVulns))
	for i := range n {
		id := fmt.Sprintf("CVE-%d-%05d", year, 10000+i)
		line, _ := json.Marshal(map[string]any{"id": id, "status": "Analyzed", "description": "test " + id, "cwes": []string{}})
		must(w.Add(id, line))
	}
	must(w.Stream(streamRanges))
	_, ref, err := w.Finish(nil, at, at.Add(24*time.Hour), bundle.Ed25519Signer{Key: k.online})
	must(err)
	must(bundle.WritePointer(dir, bundle.Pointer{Feed: FeedV2, Sequence: seq, Snapshot: ref, CreatedAt: at, ExpiresAt: at.Add(24 * time.Hour)},
		bundle.Ed25519Signer{Key: k.online}))
	pub := k.online.Public().(ed25519.PublicKey)
	rootPub := k.root.Public().(ed25519.PublicKey)
	ks := feedsign.KeySet{Kind: vulnbundle.KeySetKind, Version: 1, IssuedAt: at.Add(-time.Hour), NotAfter: at.Add(30 * 24 * time.Hour),
		Keys:      []jobsign.PublicKey{{KeyID: jobsign.KeyID(pub), Algorithm: jobsign.Algorithm, PublicKey: base64.StdEncoding.EncodeToString(pub)}},
		RootKeyID: k.rootID, RootPublicKey: base64.StdEncoding.EncodeToString(rootPub)}
	payload, _ := json.Marshal(ks)
	env, err := feedsign.Sign(k.root, vulnbundle.KeySetPayloadType, payload)
	must(err)
	must(os.WriteFile(filepath.Join(dir, vulnbundle.KeySetFile), env, 0o600))
	return dir
}

func newNetImporter(t *testing.T, srv *feedpintest.Server, k pinKeys, at time.Time) (*Importer, *memChunks) {
	t.Helper()
	im, _ := newTestImporter(t, Config{RootKeyID: k.rootID}, &fakeCorpus{}, nil)
	im.cfg.BaseURL = srv.BaseURL()
	im.now = func() time.Time { return at.Add(time.Minute) }
	store := &memChunks{cves: map[string]uint64{}}
	im.WithChunks(store, Transfer{Client: srv.Client(), CacheDir: t.TempDir()})
	return im, store
}

// A release published while an import runs moves "latest": the import
// still completes from the release its pointer named. Without pinning the
// run fails as in production ("chunk N/M: every origin failed: http 404").
func TestV2ReleaseMovesDuringImport(t *testing.T) {
	ctx := context.Background()
	k, at := newPinKeys(t), time.Now().UTC().Truncate(time.Second)
	rel1 := writeRelease(t, k, at, 1, 2091, 12)
	rel2 := writeRelease(t, k, at, 2, 2092, 12)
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
			im, store := newNetImporter(t, srv, k, at)
			res, err := im.Run(ctx)
			if err != nil {
				t.Fatalf("import failed when latest moved: %v", err)
			}
			if !moved || res.Sequence != 1 || store.cp.Applied != 1 || len(store.cves) != 12 {
				t.Fatalf("moved %v, result %+v, checkpoint %+v, %d cves", moved, res, store.cp, len(store.cves))
			}
			for _, p := range srv.Requests() {
				if strings.Contains(p, "/sha256-") && !strings.HasPrefix(p, "/releases/download/v1-1/") {
					t.Fatalf("chunk read outside the pinned release: %s", p)
				}
			}
			// The next run takes the new release.
			res, err = im.Run(ctx)
			if err != nil || res.Sequence != 2 || store.cp.Applied != 2 {
				t.Fatalf("next run: %+v %v", res, err)
			}
		})
	}
}

// The release the pointer names is gone: the run falls back to "latest".
func TestV2PinnedReleaseMissingFallsBackToLatest(t *testing.T) {
	k, at := newPinKeys(t), time.Now().UTC().Truncate(time.Second)
	srv := feedpintest.New(t)
	srv.Publish("not-v1-3", writeRelease(t, k, at, 3, 2093, 5))
	im, store := newNetImporter(t, srv, k, at)
	if res, err := im.Run(context.Background()); err != nil || res.Sequence != 3 || len(store.cves) != 5 {
		t.Fatalf("fallback: %+v %v", res, err)
	}
}

// Pinning chooses only where files come from: a "latest" pointer naming a
// release signed under another root is refused and nothing is applied.
func TestV2PinnedReleaseStillVerified(t *testing.T) {
	k, at := newPinKeys(t), time.Now().UTC().Truncate(time.Second)
	srv := feedpintest.New(t)
	srv.Publish("v1-7", writeRelease(t, newPinKeys(t), at, 7, 2097, 3))
	im, store := newNetImporter(t, srv, k, at)
	if _, err := im.Run(context.Background()); err == nil || len(store.cves) != 0 || store.cp.Applied != 0 {
		t.Fatalf("foreign release accepted: %v (%d cves)", err, len(store.cves))
	}
}
