package audit

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Repository defines the interface for audit log persistence.
type Repository interface {
	// Create persists a new audit log entry.
	Create(ctx context.Context, log *AuditLog) error

	// CreateBatch persists multiple audit log entries.
	CreateBatch(ctx context.Context, logs []*AuditLog) error

	// GetByTenantAndID retrieves an audit log by tenant and ID.
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*AuditLog, error)

	// List retrieves audit logs matching the filter with pagination.
	List(ctx context.Context, filter Filter, page pagination.Pagination) (pagination.Result[*AuditLog], error)

	// Count returns the count of audit logs matching the filter.
	Count(ctx context.Context, filter Filter) (int64, error)

	// Retention does not delete rows in place (that broke the hash chain);
	// see ChainRetentionRepository in retention.go.

	// GetLatestByResource retrieves the latest audit log for a resource within a tenant.
	// tenantID MUST be provided to prevent cross-tenant reads.
	GetLatestByResource(ctx context.Context, tenantID shared.ID, resourceType ResourceType, resourceID string) (*AuditLog, error)

	// ListByActor retrieves audit logs for a specific actor within a tenant.
	// tenantID MUST be provided to prevent cross-tenant reads — an actor's
	// activity is otherwise visible to any tenant that knows the actor id.
	ListByActor(ctx context.Context, tenantID, actorID shared.ID, page pagination.Pagination) (pagination.Result[*AuditLog], error)

	// ListByResource retrieves audit logs for a specific resource within a tenant.
	// tenantID MUST be provided to prevent cross-tenant reads.
	ListByResource(ctx context.Context, tenantID shared.ID, resourceType ResourceType, resourceID string, page pagination.Pagination) (pagination.Result[*AuditLog], error)

	// CountByAction counts occurrences of an action within a time range.
	CountByAction(ctx context.Context, tenantID *shared.ID, action Action, since time.Time) (int64, error)

	// LatestChainHash returns the hash of the newest chain entry for
	// the tenant, or "" if the tenant has no chain yet. Used by the
	// audit service when computing the next hash.
	LatestChainHash(ctx context.Context, tenantID shared.ID) (string, error)

	// AppendChainEntry inserts a new row into audit_log_chain. Must be
	// called AFTER the audit_logs row exists — the FK is enforced.
	// Idempotent on (audit_log_id) PK collision so retries don't
	// duplicate.
	AppendChainEntry(ctx context.Context, entry ChainEntry) error

	// GetSystemByID returns a tenant-less audit log by id. It exists so the
	// chain verifier can resolve entries on the SystemChainTenantID chain,
	// whose audit_logs rows have tenant_id IS NULL.
	//
	// Deliberately a separate method rather than relaxing GetByTenantAndID:
	// that one is a tenant-isolation boundary, and widening it so a sentinel
	// matches NULL rows is exactly the kind of change that later leaks a real
	// tenant's rows. This one can only ever return rows with no tenant.
	GetSystemByID(ctx context.Context, id shared.ID) (*AuditLog, error)

	// ListChainEntries returns up to limit chain rows whose chain_position is
	// greater than afterPosition, ordered by chain_position ASC. It is a
	// keyset page: callers walk a whole chain by passing the last position
	// they saw (0 to start). A single unpaged call is NOT a whole chain —
	// that is how the verifier stopped looking past the first 10,000 rows.
	ListChainEntries(ctx context.Context, tenantID shared.ID, afterPosition int64, limit int) ([]ChainEntry, error)

	// ApplyChainRebaseline re-signs a tenant's chain in ONE transaction: it
	// records the rebaseline header, archives the old and new hashes of every
	// rewritten entry, and overwrites prev_hash + hash. Used ONLY by the admin
	// re-baseline operation (re-signing the chain after a known-benign hashing
	// change, e.g. the timestamp-precision fix); it is not part of the normal
	// append flow.
	//
	// It returns ErrChainRebaselineConflict, and changes nothing, when the chain
	// no longer matches what the rebaseline was computed from: an entry's
	// stored hashes differ from Old*, or the chain's last position is not
	// LastChainPosition (an entry was appended, or the chain is longer than
	// the rebaseline walked).
	ApplyChainRebaseline(ctx context.Context, rb ChainRebaseline) error
}

// ChainRewrite is one audit_log_chain row a rebaseline re-signs: the hashes it
// had and the hashes it gets.
type ChainRewrite struct {
	AuditLogID    shared.ID
	ChainPosition int64
	OldPrevHash   string
	OldHash       string
	NewPrevHash   string
	NewHash       string
}

// ChainRebaseline is one admin rebaseline of a tenant's chain. It is archived
// in audit_chain_rebaselines / audit_chain_rebaseline_entries so the hashes it
// overwrote can be reviewed afterwards.
type ChainRebaseline struct {
	ID       shared.ID
	TenantID shared.ID
	// ActorID is the admin who ran it; nil when unknown.
	ActorID *shared.ID
	// EntriesTotal is how many chain entries were walked.
	EntriesTotal int
	// LastChainPosition is the position of the last entry walked (0 for an
	// empty chain). The apply refuses if the chain's tail has moved.
	LastChainPosition int64
	// Rewrites holds only the entries whose hashes change.
	Rewrites []ChainRewrite
}

// SystemChainTenantID is the chain that tenant-less audit events are
// appended to.
//
// The hash chain is keyed by tenant, and authentication events genuinely
// have no tenant: at login a user may belong to several tenants and has
// not chosen one yet. So they were skipped — and on the live database
// that meant 925 of 1075 audit rows (86%), including EVERY auth.login,
// auth.register and auth.failed, carried no tamper evidence at all. An
// attacker with database access could delete the record of their own
// login, or of the failed attempts that preceded it, and the chain
// verifier would report the trail intact, because it only ever walked
// rows that were chained.
//
// Nothing documented that exclusion — it was a consequence of the
// per-tenant design, not a decision.
//
// A sentinel is used rather than making audit_log_chain.tenant_id
// nullable, because that column is a tenant-isolation boundary and
// loosening it is the more dangerous change. All-Fs is deliberate: its
// version nibble is 'f', and uuid.NewV7 / uuid.New can only ever emit 7
// or 4 there, so no generated ID can collide with it. The all-ZEROS
// UUID was rejected for the opposite reason — it is the zero value of
// shared.ID, which several call sites already test with IsZero() to mean
// "unset".
var SystemChainTenantID = shared.MustIDFromString("ffffffff-ffff-ffff-ffff-ffffffffffff")

// ChainEntry is one row of the tamper-evident audit hash-chain.
// Mirrors the audit_log_chain table (migration 000154).
type ChainEntry struct {
	AuditLogID    shared.ID
	TenantID      shared.ID
	PrevHash      string // "" for the first entry per tenant
	Hash          string // SHA-256 hex (64 chars)
	ChainPosition int64  // monotonic per tenant
	CreatedAt     time.Time
	// HashVersion is how Hash was computed: ChainHashV1 (the application hash
	// over action, resource type, resource id, result and time) or ChainHashV2
	// (the database hash over the whole row, see RowPayload).
	HashVersion int
	// RowPayload is the canonical text of the audit row a version 2 hash
	// covers (database function audit_log_row_payload), read with the entry.
	// Empty for version 1 entries and when the audit row is gone.
	RowPayload string
	// Source is the audit row behind the entry, read with it. Nil when there
	// is no such row within the chain's own organization (or among the
	// organization-less rows, for the system chain).
	Source *ChainSource
}

// ChainSource is what a version 1 chain hash covers of an audit row.
type ChainSource struct {
	Action       string
	ResourceType string
	ResourceID   string
	Result       string
	LoggedAt     time.Time
}

// Chain hash versions (audit_log_chain.hash_version).
const (
	ChainHashV1 = 1
	ChainHashV2 = 2
)

// Filter defines criteria for filtering audit logs.
type Filter struct {
	TenantID      *shared.ID
	ActorID       *shared.ID
	Actions       []Action
	ResourceTypes []ResourceType
	ResourceID    *string
	Results       []Result
	Severities    []Severity
	Categories    []string
	RequestID     *string
	SessionID     *string
	Since         *time.Time
	Until         *time.Time
	SearchTerm    *string // Search in message, resource name, actor email
	SortBy        string
	SortOrder     string // "asc" or "desc"
	ExcludeSystem bool   // Exclude system events
	// Via is a parsed via filter (vialabel.ParseFilter): the entries an AI
	// agent or an API key made. It needs TenantID.
	Via string
}

// NewFilter creates a new empty filter.
func NewFilter() Filter {
	return Filter{}
}

// WithTenantID sets the tenant ID filter.
func (f Filter) WithTenantID(tenantID shared.ID) Filter {
	f.TenantID = &tenantID
	return f
}

// WithActorID sets the actor ID filter.
func (f Filter) WithActorID(actorID shared.ID) Filter {
	f.ActorID = &actorID
	return f
}

// WithActions sets the actions filter.
func (f Filter) WithActions(actions ...Action) Filter {
	f.Actions = actions
	return f
}

// WithResourceTypes sets the resource types filter.
func (f Filter) WithResourceTypes(types ...ResourceType) Filter {
	f.ResourceTypes = types
	return f
}

// WithResourceID sets the resource ID filter.
func (f Filter) WithResourceID(resourceID string) Filter {
	f.ResourceID = &resourceID
	return f
}

// WithResults sets the results filter.
func (f Filter) WithResults(results ...Result) Filter {
	f.Results = results
	return f
}

// WithSeverities sets the severities filter.
func (f Filter) WithSeverities(severities ...Severity) Filter {
	f.Severities = severities
	return f
}

// WithCategories sets the categories filter.
func (f Filter) WithCategories(categories ...string) Filter {
	f.Categories = categories
	return f
}

// WithRequestID sets the request ID filter.
func (f Filter) WithRequestID(requestID string) Filter {
	f.RequestID = &requestID
	return f
}

// WithSessionID sets the session ID filter.
func (f Filter) WithSessionID(sessionID string) Filter {
	f.SessionID = &sessionID
	return f
}

// WithSince sets the since time filter.
func (f Filter) WithSince(since time.Time) Filter {
	f.Since = &since
	return f
}

// WithUntil sets the until time filter.
func (f Filter) WithUntil(until time.Time) Filter {
	f.Until = &until
	return f
}

// WithTimeRange sets both since and until time filters.
func (f Filter) WithTimeRange(since, until time.Time) Filter {
	f.Since = &since
	f.Until = &until
	return f
}

// WithSearchTerm sets the search term filter.
func (f Filter) WithSearchTerm(term string) Filter {
	f.SearchTerm = &term
	return f
}

// WithSort sets the sort order.
func (f Filter) WithSort(sortBy, sortOrder string) Filter {
	f.SortBy = sortBy
	f.SortOrder = sortOrder
	return f
}

// WithExcludeSystem sets the exclude system filter.
func (f Filter) WithExcludeSystem(exclude bool) Filter {
	f.ExcludeSystem = exclude
	return f
}

// IsEmpty checks if no filters are applied.
func (f Filter) IsEmpty() bool {
	return f.TenantID == nil &&
		f.ActorID == nil &&
		len(f.Actions) == 0 &&
		len(f.ResourceTypes) == 0 &&
		f.ResourceID == nil &&
		len(f.Results) == 0 &&
		len(f.Severities) == 0 &&
		len(f.Categories) == 0 &&
		f.RequestID == nil &&
		f.SessionID == nil &&
		f.Since == nil &&
		f.Until == nil &&
		f.SearchTerm == nil &&
		f.SortBy == "" &&
		!f.ExcludeSystem
}

// ExportCursor is the position after which the next export batch starts: the
// newest-first order is (logged_at, id) descending.
type ExportCursor struct {
	LoggedAt time.Time
	ID       string
}

// ExportRepository streams a tenant's audit log newest first, for the export.
// The filter must carry a tenant.
type ExportRepository interface {
	// ExportBatch returns up to limit rows after the cursor (nil: the newest).
	ExportBatch(ctx context.Context, filter Filter, after *ExportCursor, limit int) ([]*AuditLog, error)
	// HasMoreThan reports whether more than n rows match the filter.
	HasMoreThan(ctx context.Context, filter Filter, n int) (bool, error)
}
