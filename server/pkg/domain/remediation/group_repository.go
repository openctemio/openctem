package remediation

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Group is one remediation group: the set of open findings a single fix resolves.
type Group struct {
	Key            string         `json:"key"`
	Title          string         `json:"title"`
	FindingCount   int            `json:"finding_count"`
	AssetCount     int            `json:"asset_count"`
	SeverityCounts map[string]int `json:"severity_counts"`
	FixAvailable   bool           `json:"fix_available"`
}

// KeySource is what a finding's key is derived from, read from the finding,
// its package (components) and its CVE catalog entry, plus the key stored now.
type KeySource struct {
	FindingID  shared.ID
	CurrentKey string
	// CurrentTitle is the stored title ("" when no key).
	CurrentTitle string
	// CurrentVersion is the key rules version that derived the stored key
	// (0 when there is none).
	CurrentVersion int
	// Open reports whether the finding is open (the Open state lens).
	Open  bool
	Input KeyInput
}

// KeyRepository persists per-finding remediation keys and answers group queries.
// It owns the finding_remediation_keys side-table; it never writes findings.
type KeyRepository interface {
	// Upsert records (or refreshes) a finding's remediation key. Idempotent on
	// finding_id, so re-ingesting a finding keeps its key current.
	Upsert(ctx context.Context, tenantID, findingID shared.ID, key, title string) error

	// Delete removes a finding's key (e.g. when it becomes ungroupable). Deleting
	// the finding itself CASCADE-removes the row.
	Delete(ctx context.Context, tenantID, findingID shared.ID) error

	// HasStaleKeys reports a key derived by an older KeyAlgorithmVersion.
	HasStaleKeys(ctx context.Context, tenantID shared.ID) (bool, error)

	// KeySources reads the signals a key is derived from for the tenant's
	// findings with these ids, with their current key ("" when none). Ids of
	// another tenant or that do not exist are left out.
	KeySources(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) ([]KeySource, error)

	// KeySourcesByFingerprints is KeySources for the tenant's findings with
	// these fingerprints (a re-sighting at ingest knows the fingerprint).
	KeySourcesByFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) ([]KeySource, error)

	// SiblingKeySources reads the key sources of the tenant's other open
	// findings of the same installed package versions as these findings.
	SiblingKeySources(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) ([]KeySource, error)

	// FindingIDsAfter pages through the tenant's finding ids in id order
	// (keyset: ids greater than after; after zero starts at the beginning).
	FindingIDsAfter(ctx context.Context, tenantID, after shared.ID, limit int) ([]shared.ID, error)

	// TenantsWithFindings lists the tenants that have at least one finding.
	TenantsWithFindings(ctx context.Context) ([]shared.ID, error)

	// ListGroups returns groups rolled up over the tenant's OPEN findings.
	// excludeStatuses are the closed finding statuses to leave out; pentest
	// findings are always excluded (they own their lifecycle). A non-nil scope
	// keeps only findings on assets in that Layer 2 data scope.
	ListGroups(ctx context.Context, tenantID shared.ID, excludeStatuses []string, scope *shared.DataScope) ([]Group, error)

	// OpenFindingIDs returns the tenant's open, non-pentest finding IDs in a group
	// — the set a "resolve group" action transitions — narrowed to scope when
	// it is non-nil.
	OpenFindingIDs(ctx context.Context, tenantID shared.ID, key string, excludeStatuses []string, scope *shared.DataScope) ([]shared.ID, error)

	// CountByKey returns (total, resolved) non-pentest findings sharing the key —
	// total across all statuses, resolved being those in closedStatuses. Used to
	// track a solution-family campaign's progress without a generic FindingFilter.
	CountByKey(ctx context.Context, tenantID shared.ID, key string, closedStatuses []string) (total, resolved int64, err error)
}

// GroupWork is a group with how far the work on it is.
type GroupWork struct {
	Group
	// InTask findings are in a task, WithTicket findings have an issue of
	// their own, NotConfirmed findings are still new.
	InTask       int `json:"in_task"`
	WithTicket   int `json:"with_ticket"`
	NotConfirmed int `json:"not_confirmed"`
}

// GroupOwner is the primary owner of the assets of some findings of a group: a
// person or a team.
type GroupOwner struct {
	UserID   *shared.ID
	GroupID  *shared.ID
	Name     string
	Findings int
	// Free are the findings that are in no task and have no issue of their
	// own, the oldest first, at most 500.
	Free []shared.ID
}

// GroupWorkReader reads how far the work on the groups is, over the findings
// in scope (nil = all).
type GroupWorkReader interface {
	ListGroupsWork(ctx context.Context, tenantID shared.ID, excludeStatuses []string, scope *shared.DataScope, freeOnly bool) ([]GroupWork, error)
	GroupOwners(ctx context.Context, tenantID shared.ID, keys, excludeStatuses []string, scope *shared.DataScope, freeOnly bool) (map[string][]GroupOwner, error)
	// TicketKeys: the key of the active tracker issue of each finding that
	// has one.
	TicketKeys(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]string, error)
	// OwnerName: the name of a member or of a team of the organization, empty
	// when it is neither.
	OwnerName(ctx context.Context, tenantID, id shared.ID, team bool) (string, error)
}
