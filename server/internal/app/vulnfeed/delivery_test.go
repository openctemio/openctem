package vulnfeed

import (
	"context"
	"testing"
	"time"

	bundle "github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/openctem/server/internal/app/feedpin/feedpintest"
	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
)

// watchedChunks reads the delivery state while the chunks are applied.
type watchedChunks struct {
	*memChunks
	applied func()
}

func (w watchedChunks) ApplyFeedChunk(ctx context.Context, c cvecorpus.Chunk, next bundle.State) (cvecorpus.PageResult, error) {
	res, err := w.memChunks.ApplyFeedChunk(ctx, c, next)
	w.applied()
	return res, err
}

// While a bundle is applied the console shows how many of its chunks are
// done; afterwards it shows when the release was published.
func TestDeliveryProgressAndPublishedAt(t *testing.T) {
	ctx := context.Background()
	k, at := newPinKeys(t), time.Now().UTC().Truncate(time.Second)
	srv := feedpintest.New(t)
	srv.Publish("v1-1", writeRelease(t, k, at, 1, 2091, 3))
	im, store := newNetImporter(t, srv, k, at)
	var seen []Delivery
	im.WithChunks(watchedChunks{memChunks: store, applied: func() {
		d, err := im.Delivery(ctx)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, d)
	}}, im.transfer)
	if _, err := im.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("applied %d chunks: %+v", len(seen), seen)
	}
	for i, d := range seen {
		if !d.Running || d.ChunksTotal != 3 || d.ChunksDone != i+1 {
			t.Errorf("after chunk %d: %+v", i+1, d)
		}
	}
	d, err := im.Delivery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d.Running || d.ChunksTotal != 0 || !d.PublishedAt.Equal(at) || d.LastAttempt.IsZero() || d.LastSuccess.IsZero() || d.Folder {
		t.Fatalf("after the run: %+v", d)
	}
}

// The delivery says whether a relay provides the feed and when the delivery
// setting was last written: NextRun depends on both.
func TestDeliveryRelayAndChangedAt(t *testing.T) {
	ctx := context.Background()
	k, at := newPinKeys(t), time.Now().UTC().Truncate(time.Second)
	im, _ := newNetImporter(t, feedpintest.New(t), k, at)
	d, err := im.Delivery(ctx)
	if err != nil || d.Relay || !d.ChangedAt.IsZero() {
		t.Fatalf("direct: %+v %v", d, err)
	}
	dir := t.TempDir()
	im.WithRelay(func(context.Context) string { return dir })
	im.WithDeliveryChanged(func(context.Context) time.Time { return at })
	d, err = im.Delivery(ctx)
	if err != nil || !d.Relay || !d.ChangedAt.Equal(at) {
		t.Fatalf("relay: %+v %v", d, err)
	}
}
