package admin

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// =============================================================================
// Admin User Repository
// =============================================================================

// Filter represents filter options for listing admin users.
type Filter struct {
	Role     *AdminRole
	IsActive *bool
	Email    string // Partial match
	Search   string // Search in email and name
}

// Repository defines the interface for admin user persistence.
type Repository interface {
	// ==========================================================================
	// CRUD Operations
	// ==========================================================================

	// Create creates a new admin user.
	Create(ctx context.Context, admin *AdminUser) error

	// GetByID retrieves an admin user by ID.
	GetByID(ctx context.Context, id shared.ID) (*AdminUser, error)

	// GetByEmail retrieves an admin user by email.
	GetByEmail(ctx context.Context, email string) (*AdminUser, error)

	// List lists admin users with filters and pagination.
	List(ctx context.Context, filter Filter, page pagination.Pagination) (pagination.Result[*AdminUser], error)

	// Update updates an admin user.
	Update(ctx context.Context, admin *AdminUser) error

	// Delete deletes an admin user.
	Delete(ctx context.Context, id shared.ID) error

	// ==========================================================================
	// Console usage
	// ==========================================================================

	// RecordUsage records when and from where the administrator last opened the console.
	RecordUsage(ctx context.Context, id shared.ID, ip string) error

	// RecordFailedLogin counts one failed sign-in factor in the database
	// (failed_login_count + 1, never a value read earlier) and locks the
	// administrator for LockoutDuration once the count reaches
	// MaxFailedLoginAttempts. It writes only the lockout columns, so a role
	// or active-state change made meanwhile is kept, and concurrent failures
	// each count. It returns the lock's end (nil when not locked).
	RecordFailedLogin(ctx context.Context, id shared.ID, ip string, at time.Time) (*time.Time, error)

	// ResetFailedLogins clears the failed sign-in count and the lockout
	// after a completed sign-in, writing only those columns.
	ResetFailedLogins(ctx context.Context, id shared.ID) error

	// ==========================================================================
	// Human administrators (RFC-022 rev. 2)
	// ==========================================================================

	// GetByUserID returns the administrator linked to a users row, or
	// ErrAdminNotFound. The administrator signs in on the normal /login page
	// with that user account.
	GetByUserID(ctx context.Context, userID shared.ID) (*AdminUser, error)

	// LinkUser links an administrator to a users row. Returns
	// ErrUserAlreadyAdmin when the user is already linked to another
	// administrator. The account may belong to organizations (RFC-134).
	LinkUser(ctx context.Context, adminID, userID shared.ID) error

	// ==========================================================================
	// Break-glass and platform IdP (RFC-022 revision 4)
	// ==========================================================================

	// GuardedUpdate saves name, role, is_active and the break-glass marker,
	// refusing with ErrLastLocalAdmin when the change would leave no active
	// local super admin (see RFC-022 revision 4). Runs under the roster lock.
	GuardedUpdate(ctx context.Context, a *AdminUser) error

	// GuardedDelete deletes an administrator under the same rule.
	GuardedDelete(ctx context.Context, id shared.ID) error

	// GetByIdPSubject returns the administrator bound to (issuer, subject).
	GetByIdPSubject(ctx context.Context, issuer, subject string) (*AdminUser, error)

	// BindIdP binds an unbound, non-break-glass administrator to an IdP
	// identity. Returns ErrIdPBindingConflict when the administrator is already
	// bound, is break-glass, or the identity is bound to someone else.
	BindIdP(ctx context.Context, adminID shared.ID, issuer, subject string) error

	// UnbindIdP removes one administrator's IdP binding.
	UnbindIdP(ctx context.Context, adminID shared.ID) error

	// SetPasswordChangeRequired sets or clears the temporary-password marker.
	SetPasswordChangeRequired(ctx context.Context, adminID shared.ID, required bool) error

	// SetBreakGlassTestedAt records a confirmed break-glass test.
	SetBreakGlassTestedAt(ctx context.Context, adminID shared.ID, at time.Time) error

	// ListActive returns every active administrator (the alert recipients).
	ListActive(ctx context.Context) ([]*AdminUser, error)

	// ==========================================================================
	// Statistics
	// ==========================================================================

	// Count counts admin users with optional filter.
	Count(ctx context.Context, filter Filter) (int, error)

	// CountByRole counts admin users by role.
	CountByRole(ctx context.Context, role AdminRole) (int, error)
}

// =============================================================================
// Audit Log Repository
// =============================================================================

// AuditLogRepository defines the interface for audit log persistence.
// Audit logs are append-only (no update or delete operations).
type AuditLogRepository interface {
	// Create creates a new audit log entry.
	Create(ctx context.Context, log *AuditLog) error

	// GetByID retrieves an audit log by ID.
	GetByID(ctx context.Context, id shared.ID) (*AuditLog, error)

	// List lists audit logs with filters and pagination.
	// Results are ordered by created_at DESC (newest first).
	List(ctx context.Context, filter AuditLogFilter, page pagination.Pagination) (pagination.Result[*AuditLog], error)

	// ListByAdmin lists audit logs for a specific admin.
	ListByAdmin(ctx context.Context, adminID shared.ID, page pagination.Pagination) (pagination.Result[*AuditLog], error)

	// ListByResource lists audit logs for a specific resource.
	ListByResource(ctx context.Context, resourceType string, resourceID shared.ID, page pagination.Pagination) (pagination.Result[*AuditLog], error)

	// Count counts audit logs with optional filter.
	Count(ctx context.Context, filter AuditLogFilter) (int64, error)

	// GetRecentActions returns the most recent actions (for dashboard).
	GetRecentActions(ctx context.Context, limit int) ([]*AuditLog, error)

	// GetFailedActions returns recent failed actions (for monitoring).
	GetFailedActions(ctx context.Context, since time.Duration, limit int) ([]*AuditLog, error)

	// ==========================================================================
	// Retention Management
	// ==========================================================================

	// DeleteOlderThan prunes the oldest rows written before olderThan (never
	// newer than a year), as a prefix of the hash chain, and anchors the
	// chain where they ended. Returns the number of rows deleted. The table is
	// append-only: this is the only deletion the database accepts.
	DeleteOlderThan(ctx context.Context, olderThan time.Time) (int64, error)

	// CountOlderThan counts audit logs older than the specified time.
	// Used to estimate the number of logs that will be deleted.
	CountOlderThan(ctx context.Context, olderThan time.Time) (int64, error)

	// VerifyChain walks the hash chain from the newest retention anchor to
	// the tail and reports every row that does not verify.
	VerifyChain(ctx context.Context) (*AuditChainReport, error)
}

// AuditChainEntry is an audit row as written, with its place in the hash
// chain (the database computes it on insert).
type AuditChainEntry struct {
	Log      *AuditLog
	Position int64
	PrevHash string
	Hash     string
}

// AuditChainBreakLimit bounds the breaks one verification reports.
const AuditChainBreakLimit = 100

// Reasons a row of the administrators' audit chain does not verify.
const (
	// ChainBreakChanged: the row's content no longer gives its stored hash.
	ChainBreakChanged = "changed"
	// ChainBreakLink: the row does not link to the row before it.
	ChainBreakLink = "link"
	// ChainBreakGap: rows are missing before this one.
	ChainBreakGap = "gap"
)

// AuditChainBreak is one row of the administrators' audit chain that does
// not verify.
type AuditChainBreak struct {
	Position int64  `json:"position"`
	ID       string `json:"id"`
	Reason   string `json:"reason"`
}

// AuditChainReport is the state of the administrators' audit chain.
type AuditChainReport struct {
	// Entries is the number of rows walked.
	Entries int64 `json:"entries"`
	// FirstPosition and LastPosition bound the rows online (0 when none).
	FirstPosition int64 `json:"first_position"`
	LastPosition  int64 `json:"last_position"`
	// AnchorPosition is where the newest retention prune left the chain (0
	// when nothing was pruned).
	AnchorPosition int64 `json:"anchor_position"`
	// Breaks lists the rows that do not verify, at most AuditChainBreakLimit;
	// Truncated says there were more.
	Breaks    []AuditChainBreak `json:"breaks"`
	Truncated bool              `json:"truncated"`
	// VerifiedAt is when the walk ran.
	VerifiedAt time.Time `json:"verified_at"`
	// Head is the chain's newest position and its hash (the newest anchor
	// when no row is online; absent for an empty chain). An offline copy of
	// the rows and this head let a reader verify the log without the
	// database, and compare the head with an earlier copy: a rewritten chain
	// no longer ends in the hash recorded before. It is part of the report in
	// every edition, with or without a forwarding sink.
	Head *AuditChainHead `json:"head,omitempty"`
}

// AuditChainHead is the newest link of the administrators' audit chain.
type AuditChainHead struct {
	Position int64  `json:"position"`
	Hash     string `json:"hash"`
}

// OK reports whether every row verified.
func (r *AuditChainReport) OK() bool { return r != nil && len(r.Breaks) == 0 }
