// Package feedpin keeps one feed import on one release.
//
// The feed publishers release hourly (vulnerability feed) or daily
// (program feed) and the newest release is served under
// "<release base>/latest/download". An import reads the signed pointer,
// then its manifest, then hundreds of chunks over several minutes. When a
// new release is published meanwhile, "latest" moves, and the chunks the
// manifest names are no longer under it: the download 404s and the whole
// import is dropped.
//
// A run therefore reads the pointer from "latest" once, takes its sequence,
// and downloads everything else from that release's own address
// "<release base>/download/<tag>". The "latest" address stays as the next
// origin (a release removed by retention falls back to it, as before), and
// mirrors and local directories are kept as they are.
//
// Trust does not change: the sequence is read from the pointer WITHOUT
// verifying it and is only used to choose where files are downloaded from.
// The bundle consumer verifies the key set, the pointer, the manifest pins
// and every chunk's hash exactly as before, whatever origin served them.
// A wrong sequence (a stale or hostile origin) at worst names a release
// that is refused (rollback, expiry, signature) or missing (404: the next
// origin is used). The tag is formatted from a number, so it cannot change
// the host or escape the release path.
package feedpin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/openctemio/contract/transfer"
	"github.com/prometheus/client_golang/prometheus"
)

// LatestPath is the path a release host serves its newest release under.
const LatestPath = "/latest/download"

// MaxPointerBytes bounds the pointer read to choose the release.
const MaxPointerBytes = 64 << 10

// Tag is the release tag of a feed sequence. Both feed publishers tag each
// release "v1-<sequence>" (the v1 pointer of a release carries this tag
// and the platform checks that it matches the sequence). A release tagged
// otherwise is simply not found under it, and the run falls back to the
// "latest" origin.
func Tag(sequence uint64) string { return fmt.Sprintf("v1-%d", sequence) }

// envelope is the part of a DSSE envelope the sequence is read from.
type envelope struct {
	Payload []byte `json:"payload"`
}

// PointerSequence returns the sequence a signed pointer names, WITHOUT
// verifying the signature: the caller only uses it to choose the release
// to download from, and the consumer verifies every file it then reads.
func PointerSequence(raw []byte) (uint64, error) {
	if len(raw) > MaxPointerBytes {
		return 0, errors.New("feedpin: pointer too large")
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, fmt.Errorf("feedpin: pointer envelope: %w", err)
	}
	var p struct {
		Sequence uint64 `json:"sequence"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return 0, fmt.Errorf("feedpin: pointer payload: %w", err)
	}
	if p.Sequence == 0 {
		return 0, errors.New("feedpin: pointer has no sequence")
	}
	return p.Sequence, nil
}

// ReleaseURL returns the address of release tag on the host of a "latest"
// origin URL ("<base>/latest/download" becomes "<base>/download/<tag>");
// false when the URL is not a "latest" origin.
func ReleaseURL(latestURL, tag string) (string, bool) {
	trimmed := strings.TrimRight(latestURL, "/")
	base, ok := strings.CutSuffix(trimmed, LatestPath)
	if !ok || base == "" || tag == "" {
		return "", false
	}
	return base + "/download/" + url.PathEscape(tag), true
}

// Origins returns the origins of a run pinned to release tag: before each
// "latest" URL origin, the same host's release address. Every other origin
// (mirrors that are not "latest" origins, local directories) keeps its
// place. False when no origin can be pinned.
func Origins(origins []transfer.Origin, tag string) ([]transfer.Origin, bool) {
	out := make([]transfer.Origin, 0, 2*len(origins))
	pinned := false
	for _, o := range origins {
		if o.URL != "" {
			if u, ok := ReleaseURL(o.URL, tag); ok {
				name := o.Name
				if name != "" {
					name += "@" + tag
				}
				out = append(out, transfer.Origin{URL: u, Name: name})
				pinned = true
			}
		}
		out = append(out, o)
	}
	return out, pinned
}

// conditionalDir is where a transfer.Fetcher keeps the copies of small
// files it revalidates with If-None-Match (contract/transfer fetch.go).
// A release's files never change, so the copies kept for one release are
// useless once the run moves to the next one, and they are keyed by URL:
// without removal they would grow by one release's small files per
// release.
const conditionalDir = "etag"

// DropConditionalCache removes the revalidation copies under a fetcher's
// cache directory. Blobs (the chunks, shared by digest across releases)
// are kept. Only a cache directory used by release-pinned fetchers is
// passed here.
func DropConditionalCache(cacheDir string) error {
	if cacheDir == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(cacheDir, conditionalDir))
}

// Meter sums the transfer counters of a feed's fetchers over the life of
// the process: the long-lived one that reads the pointer and the one pinned
// to each release. Safe for concurrent use.
type Meter struct {
	mu   sync.Mutex
	done transfer.Stats
	live map[*transfer.Fetcher]struct{}
}

// Track adds f's counters; release (idempotent) keeps what f counted so
// far and stops reading it.
func (m *Meter) Track(f *transfer.Fetcher) (release func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.live == nil {
		m.live = map[*transfer.Fetcher]struct{}{}
	}
	m.live[f] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if _, ok := m.live[f]; ok {
				delete(m.live, f)
				m.done = add(m.done, f.Stats())
			}
		})
	}
}

// Stats returns the summed counters.
func (m *Meter) Stats() transfer.Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.done
	for f := range m.live {
		s = add(s, f.Stats())
	}
	return s
}

func add(a, b transfer.Stats) transfer.Stats {
	return transfer.Stats{
		Fetched: a.Fetched + b.Fetched, Bytes: a.Bytes + b.Bytes, CacheHits: a.CacheHits + b.CacheHits,
		NotModified: a.NotModified + b.NotModified, Retries: a.Retries + b.Retries, Resumes: a.Resumes + b.Resumes,
		Fallbacks: a.Fallbacks + b.Fallbacks, Failures: a.Failures + b.Failures, CircuitSkip: a.CircuitSkip + b.CircuitSkip,
	}
}

// Register exposes the summed counters under the names and help texts of
// transfer.Fetcher.Register (<namespace>_transfer_<counter>_total, label
// feed), so dashboards keep working.
func (m *Meter) Register(reg prometheus.Registerer, namespace, feed string) error {
	counters := []struct {
		name, help string
		get        func(transfer.Stats) uint64
	}{
		{"files_fetched", "Files delivered by an origin.", func(s transfer.Stats) uint64 { return s.Fetched }},
		{"bytes", "Bytes downloaded.", func(s transfer.Stats) uint64 { return s.Bytes }},
		{"cache_hits", "Blobs served from the local cache.", func(s transfer.Stats) uint64 { return s.CacheHits }},
		{"not_modified", "Small files answered 304 Not Modified.", func(s transfer.Stats) uint64 { return s.NotModified }},
		{"retries", "Attempts after a transient failure.", func(s transfer.Stats) uint64 { return s.Retries }},
		{"resumes", "Partial downloads continued with a Range request.", func(s transfer.Stats) uint64 { return s.Resumes }},
		{"fallbacks", "Files delivered by an origin other than the first.", func(s transfer.Stats) uint64 { return s.Fallbacks }},
		{"failures", "Files no origin delivered.", func(s transfer.Stats) uint64 { return s.Failures }},
		{"circuit_skips", "Origins skipped because their circuit was open.", func(s transfer.Stats) uint64 { return s.CircuitSkip }},
	}
	for _, c := range counters {
		get := c.get
		cf := prometheus.NewCounterFunc(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "transfer", Name: c.name + "_total", Help: c.help,
			ConstLabels: prometheus.Labels{"feed": feed},
		}, func() float64 { return float64(get(m.Stats())) })
		if err := reg.Register(cf); err != nil {
			return err
		}
	}
	return nil
}
