// Package edgelink is the domain of external attack-surface sync links
// (docs/rfcs/RFC-159-external-asm-pull-sync.md): one link joins an
// organization to one edge sensor that scans the organization's public
// scope from the internet. The edge's results travel as sealed sync-feed/v1
// objects through a mailbox neither side listens on, ferried by one of the
// organization's own relay sensors.
package edgelink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Status is where a link is in its life.
type Status string

// Statuses.
const (
	// StatusPairing: the offer is out; the platform waits for the edge's hello.
	StatusPairing Status = "pairing"
	// StatusAwaitingApproval: a hello arrived; a person compares the check
	// and approves. Never automatic.
	StatusAwaitingApproval Status = "awaiting_approval"
	// StatusActive: the edge's keys are pinned; pages are pulled.
	StatusActive Status = "active"
	// StatusRevoking: a revoked scope document waits to reach the edge.
	StatusRevoking Status = "revoking"
	// StatusRevoked: ended; the platform's keys are wiped.
	StatusRevoked Status = "revoked"
	// StatusFailed: pairing expired; the platform's keys are wiped.
	StatusFailed Status = "failed"
)

// Live reports whether the link is scheduled (it has keys and a relay job
// to run).
func (s Status) Live() bool {
	switch s {
	case StatusPairing, StatusAwaitingApproval, StatusActive, StatusRevoking:
		return true
	}
	return false
}

// Limits.
const (
	// MaxLinksPerTenant bounds the links an organization keeps (revoked and
	// failed links do not count).
	MaxLinksPerTenant = 5
	// MaxCreatesPerHour bounds link creation per organization.
	MaxCreatesPerHour = 5
	// MaxNameLen bounds a link name.
	MaxNameLen = 100
	// MaxApproveTries is how many wrong checks end a pairing.
	MaxApproveTries = 5
	// MaxAllowedAddresses bounds the source ranges of a public outbox.
	MaxAllowedAddresses = 16
)

// Transport is how the edge's sealed pages reach the relay sensor.
type Transport string

// Transports. Links added before the transport was recorded have none.
const (
	// TransportBucket: an S3-compatible bucket both sides reach.
	TransportBucket Transport = "bucket"
	// TransportTunnel: the edge host serves an outbox over a private tunnel.
	TransportTunnel Transport = "tunnel"
	// TransportPublic: the outbox listens on a public address, for the
	// allowed source ranges only.
	TransportPublic Transport = "public"
	// TransportFolder: a folder both sides use (a shared or carried disk).
	TransportFolder Transport = "folder"
)

// Valid reports whether t is one of the transports.
func (t Transport) Valid() bool {
	switch t {
	case TransportBucket, TransportTunnel, TransportPublic, TransportFolder:
		return true
	}
	return false
}

// Errors.
var (
	ErrNotFound      = fmt.Errorf("%w: edge link not found", shared.ErrNotFound)
	ErrLimit         = fmt.Errorf("%w: edge link limit reached", shared.ErrConflict)
	ErrState         = fmt.Errorf("%w: edge link is not in a state that allows this", shared.ErrConflict)
	ErrCheckMismatch = fmt.Errorf("%w: the check does not match", shared.ErrValidation)
	ErrInvalid       = fmt.Errorf("%w: invalid edge link", shared.ErrValidation)
	// ErrTooManyTries: the fifth wrong check ended the pairing.
	ErrTooManyTries = fmt.Errorf("%w: too many wrong checks", shared.ErrConflict)
	// ErrStale: the link changed (or ended) since it was read; re-read it.
	ErrStale = fmt.Errorf("%w: edge link changed meanwhile", shared.ErrConflict)
)

var mailboxRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ValidMailbox reports whether s is a mailbox name: a short label the relay
// host maps to its own mailbox settings. A URL, a path or a credential is
// never one. The same rule as the relay sensor's mailbox file (sdk-go
// sensorkit.LoadEdgeMailboxes): it refuses a name this would let through.
func ValidMailbox(s string) bool { return mailboxRe.MatchString(s) }

// CleanName trims a link name and checks its length and characters.
func CleanName(s string) (string, error) {
	n := strings.TrimSpace(s)
	if n == "" || len([]rune(n)) > MaxNameLen {
		return "", fmt.Errorf("%w: name must have 1 to %d characters", ErrInvalid, MaxNameLen)
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: name has a control character", ErrInvalid)
		}
	}
	return n, nil
}

// Dropped is a scope entry the builder left out, with its reason.
type Dropped struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Link is one link. Key material is held only as ciphertext (SignSeedEnc,
// DecryptKeyEnc); the edge's public keys are not secret.
type Link struct {
	ID            shared.ID
	TenantID      shared.ID
	Name          string
	LinkID        [16]byte
	Mailbox       string
	RelaySensorID *shared.ID
	Status        Status
	// Transport is set when the link is added and never changes; "" for a
	// link added before it was recorded.
	Transport Transport
	// ApproveFailures counts the wrong checks typed for this pairing.
	ApproveFailures int

	SignSeedEnc   string
	DecryptKeyEnc string

	PairingCodeHash string
	OfferName       string
	OfferObject     []byte
	OfferExpiresAt  *time.Time
	OfferDelivered  bool

	HelloSignPub    []byte
	HelloEncPub     []byte
	HelloCheck      string
	HelloVersion    string
	HelloReceivedAt *time.Time

	EdgeSignPub []byte
	EdgeEncPub  []byte
	ApprovedAt  *time.Time
	ApprovedBy  *shared.ID

	ScopeSeq         uint64
	ScopeDigest      []byte
	ScopeIssuedAt    *time.Time
	ScopeBodyHash    []byte
	ScopeAckSeq      uint64
	ScopeResync      bool
	ScopeExpiresAt   *time.Time
	ScopeDropped     []Dropped
	ScopeCounts      map[string]int
	PendingScopeName string
	PendingScope     []byte
	PendingAttempts  int

	PageSeq           uint64
	PageDigest        []byte
	PageIssuedAt      *time.Time
	IndexFirst        *uint64
	IndexLast         *uint64
	IndexIssuedAt     *time.Time
	Resync            bool
	SnapshotID        string
	SnapshotStartedAt *time.Time

	OpenCommandID *shared.ID
	NextSyncAt    *time.Time
	LastPullAt    *time.Time
	LastError     string
	LastErrorAt   *time.Time
	PagesTotal    int64
	ReportsTotal  int64
	DroppedCounts map[string]int64

	CreatedBy *shared.ID
	CreatedAt time.Time
	UpdatedAt time.Time
	// Version is the row version the link was read at (optimistic
	// concurrency: Update refuses a stale copy with ErrStale).
	Version   int64
	RevokedAt *time.Time
}

// AddDropped adds n to the count of records dropped for reason.
func (l *Link) AddDropped(reason string, n int64) {
	if n <= 0 {
		return
	}
	if l.DroppedCounts == nil {
		l.DroppedCounts = map[string]int64{}
	}
	l.DroppedCounts[reason] += n
}

// SetError records an error class (never attacker-chosen text).
func (l *Link) SetError(class string, now time.Time) {
	l.LastError = class
	l.LastErrorAt = &now
}

// WipeKeys forgets every key and pending object of the link.
func (l *Link) WipeKeys() {
	l.SignSeedEnc, l.DecryptKeyEnc = "", ""
	l.OfferObject, l.OfferName, l.PairingCodeHash = nil, "", ""
	l.PendingScope, l.PendingScopeName = nil, ""
	l.HelloSignPub, l.HelloEncPub, l.HelloCheck = nil, nil, ""
}

// MarshalCounts encodes a count map for storage.
func MarshalCounts[V int | int64](m map[string]V) []byte {
	if len(m) == 0 {
		return []byte("{}")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// Object is one sealed object a relay uploaded for an open command.
type Object struct {
	Kind string
	Seq  uint64
	Data []byte
}

// Object kinds the relay uploads.
const (
	ObjectPage  = "page"
	ObjectIndex = "index"
	ObjectHello = "hello"
)

// ErrObjectExists is returned when the command already holds an object at
// that kind and sequence.
var ErrObjectExists = errors.New("edgelink: object already uploaded")

// ErrJobClosed is returned when the link no longer holds the command open
// (it was revoked or settled), so nothing more is spooled for it.
var ErrJobClosed = errors.New("edgelink: the job is closed")

// Repository stores links and their spooled objects. Every method is
// tenant-scoped.
type Repository interface {
	Create(ctx context.Context, l *Link) error
	Get(ctx context.Context, tenantID, id shared.ID) (*Link, error)
	List(ctx context.Context, tenantID shared.ID) ([]*Link, error)
	// Update writes the whole link if its Version still matches the row and
	// the link has not ended; ErrStale otherwise. It bumps l.Version.
	Update(ctx context.Context, l *Link) error
	// CreateLimited inserts a link unless the tenant keeps maxLive live links
	// or created maxPerHour since the given time (atomic); ErrLimit then.
	CreateLimited(ctx context.Context, l *Link, maxLive, maxPerHour int, since time.Time) error
	// CountLive counts the tenant's links that are not revoked or failed.
	CountLive(ctx context.Context, tenantID shared.ID) (int, error)
	// CountCreatedSince counts the links the tenant created since t.
	CountCreatedSince(ctx context.Context, tenantID shared.ID, t time.Time) (int, error)
	// ListDue lists live links of every tenant whose next sync is due or
	// that have an open command (bounded). The links are partial (id,
	// tenant, status, next sync): re-read one with Get before working on it.
	ListDue(ctx context.Context, now time.Time, limit int) ([]*Link, error)
	// ClaimSyncDue moves next_sync_at from expected to next; false when
	// another server claimed it first.
	ClaimSyncDue(ctx context.Context, tenantID, id shared.ID, expected *time.Time, next time.Time) (bool, error)
	// GetByOpenCommand finds the link whose open command is commandID.
	GetByOpenCommand(ctx context.Context, tenantID, commandID shared.ID) (*Link, error)

	// PutObject spools an object for an open command; ErrObjectExists when
	// the slot is taken. It refuses past maxObjects for the command.
	PutObject(ctx context.Context, tenantID, linkID, commandID shared.ID, o Object, maxObjects int) error
	// Objects lists a command's spooled objects.
	Objects(ctx context.Context, tenantID, commandID shared.ID) ([]Object, error)
	// DeleteObjects removes a command's spooled objects.
	DeleteObjects(ctx context.Context, tenantID, commandID shared.ID) error
}
