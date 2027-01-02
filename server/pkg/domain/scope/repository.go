package scope

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// =============================================================================
// Target Repository
// =============================================================================

// TargetRepository defines the interface for scope target persistence.
type TargetRepository interface {
	// HasAny reports whether the tenant has an entry in any status, leaving
	// out the entries of filter.ExcludeProgramIDs. filter.TenantID is required.
	HasAny(ctx context.Context, filter TargetFilter) (bool, error)

	// Create persists a new scope target.
	Create(ctx context.Context, target *Target) error

	// GetByID retrieves a scope target by its tenant ID and ID.
	GetByID(ctx context.Context, tenantID, id shared.ID) (*Target, error)

	// Update updates an existing scope target.
	Update(ctx context.Context, target *Target) error

	// Delete removes a scope target by its tenant ID and ID.
	Delete(ctx context.Context, tenantID, id shared.ID) error

	// List retrieves scope targets with filtering and pagination.
	List(ctx context.Context, filter TargetFilter, page pagination.Pagination) (pagination.Result[*Target], error)

	// ListActive retrieves all active scope targets for a tenant.
	ListActive(ctx context.Context, tenantID shared.ID) ([]*Target, error)

	// Count returns the total number of scope targets matching the filter.
	Count(ctx context.Context, filter TargetFilter) (int64, error)

	// CountByStatus counts the tenant's targets per stored status (a status
	// with no target is absent). It honors the tenant and ExcludeProgramIDs
	// of the filter and nothing else.
	CountByStatus(ctx context.Context, filter TargetFilter) (map[Status]int64, error)

	// FindByPattern returns the tenant's entry with this type and pattern
	// and no port or protocol limit (its effective status: an active entry
	// past its expiry is expired), or nil when there is none.
	FindByPattern(ctx context.Context, tenantID shared.ID, targetType TargetType, pattern string) (*Existing, error)
}

// TargetFilter defines the filtering options for listing targets.
type TargetFilter struct {
	TenantID    *string
	TargetTypes []TargetType
	Statuses    []Status
	Tags        []string
	Search      *string
	// ExcludeProgramIDs leaves out the entries of these programs (the
	// private programs the caller may not see, RFC-065 §15.3).
	ExcludeProgramIDs []string
	// IDs, when not nil, keeps only these entries (an empty list matches
	// none): the shared provider filter.
	IDs []string
}

// =============================================================================
// Exclusion Repository
// =============================================================================

// ExclusionRepository defines the interface for scope exclusion persistence.
type ExclusionRepository interface {
	// Create persists a new scope exclusion.
	Create(ctx context.Context, exclusion *Exclusion) error

	// GetByID retrieves a scope exclusion by its tenant ID and ID.
	GetByID(ctx context.Context, tenantID, id shared.ID) (*Exclusion, error)

	// Update updates an existing scope exclusion. ErrEntryChanged when the row
	// changed since the exclusion was read.
	Update(ctx context.Context, exclusion *Exclusion) error

	// Delete removes a scope exclusion. ErrEntryChanged when the row changed
	// since the exclusion was read.
	Delete(ctx context.Context, exclusion *Exclusion) error

	// List retrieves scope exclusions with filtering and pagination.
	List(ctx context.Context, filter ExclusionFilter, page pagination.Pagination) (pagination.Result[*Exclusion], error)

	// ListActive retrieves the exclusions in effect for a tenant: approved,
	// active and unexpired (never pending or rejected).
	ListActive(ctx context.Context, tenantID shared.ID) ([]*Exclusion, error)

	// Count returns the total number of scope exclusions matching the filter.
	Count(ctx context.Context, filter ExclusionFilter) (int64, error)

	// CountByStatus counts the tenant's exclusions per stored status (a status
	// with no exclusion is absent). It honors the tenant of the filter only.
	CountByStatus(ctx context.Context, filter ExclusionFilter) (map[Status]int64, error)

	// ExpireOld marks expired exclusions as expired.
	ExpireOld(ctx context.Context) error

	// FindByPattern returns the tenant's exclusion with this type and
	// pattern (its effective status), or nil when there is none.
	FindByPattern(ctx context.Context, tenantID shared.ID, exclusionType ExclusionType, pattern string) (*Existing, error)
}

// ExclusionFilter defines the filtering options for listing exclusions.
type ExclusionFilter struct {
	TenantID       *string
	ExclusionTypes []ExclusionType
	Statuses       []Status
	IsApproved     *bool
	Search         *string
	Kinds          []ExclusionKind
	// EndsBy keeps the ones that have not ended yet and end by then.
	EndsBy *time.Time
	// IDs keeps only these; an empty non-nil list matches nothing.
	IDs []string
	// Sort is the order of List (default: newest first).
	Sort ExclusionSort
}

// ExclusionSort is an order of the exclusion list. One without an end date
// always comes after those that end.
type ExclusionSort string

const (
	ExclusionSortNewest      ExclusionSort = "-created_at"
	ExclusionSortOldest      ExclusionSort = "created_at"
	ExclusionSortEndsFirst   ExclusionSort = "expires_at"
	ExclusionSortEndsLast    ExclusionSort = "-expires_at"
	ExclusionSortPattern     ExclusionSort = "pattern"
	ExclusionSortPatternDesc ExclusionSort = "-pattern"
)

// Valid reports whether s is a known order ("" is the default).
func (s ExclusionSort) Valid() bool {
	switch s {
	case "", ExclusionSortNewest, ExclusionSortOldest, ExclusionSortEndsFirst, ExclusionSortEndsLast, ExclusionSortPattern, ExclusionSortPatternDesc:
		return true
	}
	return false
}

// =============================================================================
// List Options
// =============================================================================

// ListOptions contains common options for listing (sorting).
type ListOptions struct {
	Sort *pagination.SortOption
}

// NewListOptions creates empty list options.
func NewListOptions() ListOptions {
	return ListOptions{}
}

// WithSort adds sorting options.
func (o ListOptions) WithSort(sort *pagination.SortOption) ListOptions {
	o.Sort = sort
	return o
}

// =============================================================================
// Stats Types
// =============================================================================

// Stats represents scope configuration statistics.
type Stats struct {
	TotalTargets     int64   `json:"total_targets"`
	ActiveTargets    int64   `json:"active_targets"`
	TotalExclusions  int64   `json:"total_exclusions"`
	ActiveExclusions int64   `json:"active_exclusions"`
	Coverage         float64 `json:"coverage"`
	// Inventory is the coverage breakdown behind Coverage, counted over the
	// assets the caller may see.
	Inventory InventoryCoverage `json:"inventory"`
	// Scoped is true when Inventory and Coverage count only the assets the
	// caller may see.
	Scoped bool `json:"scoped"`
}

// InventoryCoverage is how much of the internet-facing inventory the active
// scope targets cover (research/53 SC8): InScope of InternetFacing. Excluded
// is the part an active exclusion removes (whether or not an entry covers
// it). Internal names and addresses (zone-gated) are counted apart, in none.
type InventoryCoverage struct {
	InternetFacing int64 `json:"internet_facing"`
	InScope        int64 `json:"in_scope"`
	Excluded       int64 `json:"excluded"`
	Internal       int64 `json:"internal"`
}

// NotCovered is the internet-facing inventory that no active entry covers
// and no exclusion removes: found, but neither in nor out of scope.
func (c InventoryCoverage) NotCovered() int64 {
	if n := c.InternetFacing - c.InScope - c.Excluded; n > 0 {
		return n
	}
	return 0
}

// Percent is InScope as a share of InternetFacing, rounded to two decimals
// (0 with no internet-facing inventory).
func (c InventoryCoverage) Percent() float64 {
	if c.InternetFacing <= 0 {
		return 0
	}
	p := float64(c.InScope) / float64(c.InternetFacing) * 100
	return float64(int64(p*100+0.5)) / 100
}

// Coverage represents scope coverage breakdown.
type Coverage struct {
	TotalAssets    int64                   `json:"total_assets"`
	InScopeAssets  int64                   `json:"in_scope_assets"`
	ExcludedAssets int64                   `json:"excluded_assets"`
	Percentage     float64                 `json:"percentage"`
	ByType         map[string]TypeCoverage `json:"by_type"`
}

// TypeCoverage represents coverage for a specific asset type.
type TypeCoverage struct {
	Total    int64   `json:"total"`
	InScope  int64   `json:"in_scope"`
	Excluded int64   `json:"excluded"`
	Percent  float64 `json:"percent"`
}

// MatchResult represents the result of matching an asset against scope.
type MatchResult struct {
	InScope             bool        `json:"in_scope"`
	Excluded            bool        `json:"excluded"`
	MatchedTargetIDs    []shared.ID `json:"matched_target_ids,omitempty"`
	MatchedExclusionIDs []shared.ID `json:"matched_exclusion_ids,omitempty"`
}

// AddressPattern is an address, CIDR or range entry's id and pattern, the
// only fields the shared provider filter reads.
type AddressPattern struct {
	ID         shared.ID
	TargetType TargetType
	Pattern    string
}
