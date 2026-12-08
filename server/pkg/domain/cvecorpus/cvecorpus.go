// Package cvecorpus is the platform-wide CVE corpus used by inventory
// matching: CVE records and the affected ranges of global catalog products.
// It holds no tenant data and is written only by the vulnerability bundle
// importer.
//
// Design: docs/rfcs/RFC-066-inventory-vulnerability-matching.md (§5.3).
package cvecorpus

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
)

// CVE is one corpus record and its ranges.
type CVE struct {
	ID           string
	Status       string
	Rejected     bool
	Published    *time.Time
	LastModified *time.Time
	Description  string
	CVSSScore    *float64
	CVSSVersion  string
	CVSSVector   string
	Severity     string
	CWEs         []string
	Ranges       []Range
	// TooManyRanges is set when the record named more statements than the
	// corpus keeps: the record is updated and its stored ranges are kept.
	TooManyRanges bool
}

// Range is one affected range of a CPE product, optionally only when the
// product runs on Condition.
type Range struct {
	Product   vulnmatch.CPE
	Range     vulnmatch.Range
	Condition *vulnmatch.CPE
	// Source is the advisory source of the statement: nvd (default), osv
	// or cve5.
	Source string
}

// PageResult says what one page changed.
type PageResult struct {
	Upserted      int
	RangesWritten int
	Skipped       int
}

// Store writes the corpus.
type Store interface {
	// EmptiedRanges is how many stored ranges the page would remove from
	// CVEs that keep no range although they were not rejected.
	EmptiedRanges(ctx context.Context, cves []CVE) (int, error)
	// ApplyPage writes one page in one transaction: each CVE that has
	// ranges or is already stored is upserted and its ranges replaced (a
	// rejected CVE keeps its record without ranges; a CVE with too many
	// statements keeps its old ranges); global products are created for
	// CPEs nothing resolves.
	ApplyPage(ctx context.Context, cves []CVE) (PageResult, error)
	// Counts reports the corpus size.
	Counts(ctx context.Context) (records, ranges int, err error)
}

// Chunked bundles (docs/architecture/feed-transfer.md): each chunk is
// written stamped with its bundle sequence, and finishing the bundle
// removes what it no longer holds.

// Product is one product a chunked bundle lists, by its bundle key.
type Product struct {
	Key string
	CPE vulnmatch.CPE
}

// KeyedRange is one range of a chunked bundle: its record id, the bundle
// keys of its product and condition, and the range.
type KeyedRange struct {
	Key          string
	ProductKey   string
	ConditionKey string
	Range        Range
}

// Chunk is one verified, record-validated chunk of a chunked bundle. A
// chunk holds records of one stream; the CVEs carry no ranges.
type Chunk struct {
	Sequence uint64
	Products []Product
	CVEs     []CVE
	Ranges   []KeyedRange
	// Ref names the chunk in its signed manifest.
	Ref ChunkRef
	// Snapshot: the chunk belongs to a snapshot, so it holds every record
	// of its id range and the chunk ledger applies (RFC-143 §14.3).
	Snapshot bool
}

// Streams of a vulnerability bundle, in apply order.
const (
	StreamProducts = "products"
	StreamVulns    = "vulns"
	StreamRanges   = "ranges"
)

// ChunkRef is a chunk's entry in its signed manifest: its stream, content
// digest, record count and the first and last record id it holds (ids
// compare byte-wise).
type ChunkRef struct {
	Stream  string
	SHA256  string
	FirstID string
	LastID  string
	Records int
}

// LedgerMaxAge is how long the chunk ledger trusts an applied chunk: a
// chunk applied longer ago is applied again, so any drift heals within a
// week.
const LedgerMaxAge = 7 * 24 * time.Hour

// Finish closes a chunked bundle.
type Finish struct {
	Sequence uint64
	// Snapshot: CVEs the bundle does not hold are withdrawn; otherwise only
	// the CVEs it holds are replaced.
	Snapshot bool
	// Chunks is how many chunks the snapshot's manifest lists: finishing
	// it is refused unless the chunk ledger holds every one of them.
	Chunks int
	// The removal guard: at most max(MinEmptiedLimit, MaxEmptiedShare of
	// the stored ranges) ranges may be removed from CVEs left without any
	// range that were not rejected.
	MaxEmptiedShare float64
	MinEmptiedLimit int
}

// FinishResult says what finishing a bundle changed.
type FinishResult struct {
	RangesRemoved int
	Withdrawn     int
	// Changed is how many CVEs lost a range (marked for matcher
	// re-evaluation).
	Changed int
}

// ErrLedgerIncomplete: a snapshot's chunks are not all in the chunk
// ledger (a bundle started by an importer without the ledger); finishing
// it is refused, and nothing is removed.
var ErrLedgerIncomplete = errors.New("refused: the chunk ledger does not hold every chunk of the snapshot")

// ErrRemovalLimit: finishing the bundle would remove more ranges than the
// removal guard allows.
var ErrRemovalLimit = errors.New("refused: the bundle would remove more affected ranges than allowed")
