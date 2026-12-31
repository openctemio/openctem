package vulnfeed

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
)

// How often an import is tried: every RunInterval, and every FirstRetry
// while none ever worked (NextRun).
const (
	RunInterval = feedstatus.IntervalVulnfeed
	FirstRetry  = 2 * time.Minute
	// firstRetryFor bounds the short wait of a direct import that keeps
	// failing: every try asks the publisher and logs a warning.
	firstRetryFor = time.Hour
)

// metaChunksTotal is the number of chunks of the bundle being applied.
const metaChunksTotal = "chunks_total"

// Delivery is what getting the vulnerability feed last did, read from its
// status row.
type Delivery struct {
	// Enabled: the feed is configured (a pinned root) and switched on.
	Enabled bool
	// Folder: the feed is read from a bundle directory, not fetched.
	Folder bool
	// Running: an import is in progress.
	Running bool
	// ChunksDone of ChunksTotal are applied of the bundle in progress (both
	// 0 when unknown).
	ChunksDone, ChunksTotal int
	// PublishedAt is when the applied release was published (zero: none).
	PublishedAt time.Time
	// LastAttempt is when the last run ended.
	LastAttempt time.Time
	// LastSuccess is zero when no import ever worked.
	LastSuccess time.Time
	// FailingSince is zero while the last run worked (or none ran).
	FailingSince time.Time
	// Code is the feedstatus error code of the last failed run.
	Code string
	// Relay: the feed is read from what a relay sensor delivered.
	Relay bool
	// ChangedAt is when the delivery setting was last written.
	ChangedAt time.Time
}

// NextRun is when the import after the run at last is due. The import
// controller and the console use this one rule.
//
// A delivery setting written since that run is due at once. While nothing was
// ever imported, and the checks did not refuse what was fetched, the wait is
// FirstRetry: always for a relay (the run only reads a local folder), and for
// a direct import during its first hour of failing.
func (d Delivery) NextRun(last time.Time) time.Time {
	if d.ChangedAt.After(last) {
		return last
	}
	if !d.Enabled || !d.LastSuccess.IsZero() || feedstatus.Refused(d.Code) {
		return last.Add(RunInterval)
	}
	if d.Relay || d.FailingSince.IsZero() || d.LastAttempt.Sub(d.FailingSince) < firstRetryFor {
		return last.Add(FirstRetry)
	}
	return last.Add(RunInterval)
}

// Delivery reports the state of the vulnerability feed's delivery.
func (im *Importer) Delivery(ctx context.Context) (Delivery, error) {
	if im.cfg.RootKeyID == "" {
		return Delivery{}, nil
	}
	st, err := im.status.GetBySource(ctx, SourceName)
	if err != nil {
		return Delivery{}, fmt.Errorf("vulnfeed status: %w", err)
	}
	d := Delivery{Enabled: st.IsEnabled(), Folder: im.cfg.BundleDir != "",
		Running: st.LastSyncStatus() == threatintel.SyncStateRunning}
	// The change time first: reading it refreshes the setting the relay
	// check reads.
	if im.changedAt != nil {
		d.ChangedAt = im.changedAt(ctx)
	}
	d.Relay = im.relaySpool(ctx) != ""
	if at := st.LastSyncAt(); at != nil {
		d.LastAttempt = *at
	}
	meta := st.Metadata()
	d.PublishedAt, _ = time.Parse(time.RFC3339, fmt.Sprint(meta["bundle_created_at"]))
	d.LastSuccess, _ = time.Parse(time.RFC3339, fmt.Sprint(meta[threatintel.MetaLastSuccessAt]))
	d.FailingSince, _ = time.Parse(time.RFC3339, fmt.Sprint(meta[threatintel.MetaFailingSince]))
	d.Code, _ = meta[threatintel.MetaErrorCode].(string)
	if total := chunkTotal(meta[metaChunksTotal]); d.Running && total > 0 && im.chunks != nil {
		// Progress only: a checkpoint that cannot be read hides it.
		if cp, err := im.chunks.FeedCheckpoint().Load(ctx); err == nil && cp.InProgress > 0 {
			d.ChunksDone, d.ChunksTotal = min(cp.NextChunk, total), total
		}
	}
	return d, nil
}

// chunkTotal reads the recorded chunk count (0 when absent or absurd).
func chunkTotal(v any) int {
	n := toUint(v)
	if n > math.MaxInt32 {
		return 0
	}
	return int(n)
}

// recordChunkTotal notes how many chunks the bundle being applied has, for
// the progress the console shows.
func (im *Importer) recordChunkTotal(ctx context.Context, total int) {
	st, err := im.status.GetBySource(ctx, SourceName)
	if err == nil {
		meta := st.Metadata()
		meta[metaChunksTotal] = total
		st.SetMetadata(meta)
		err = im.status.Update(ctx, st)
	}
	if err != nil {
		im.logger.Debug("vulnfeed: chunk total not recorded", "error", err)
	}
}
