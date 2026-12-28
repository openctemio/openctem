package branch

import (
	"context"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Filter defines criteria for filtering branches.
type Filter struct {
	RepositoryID *shared.ID // Repository ID (asset_repositories.asset_id)
	Name         string     // part of the name, any case
	ExactName    string     // the whole name, as git compares it
	Types        []Type
	IsDefault    *bool
	ScanStatus   *ScanStatus
	CanBeDefault bool // leaves out what NeverDefault names
}

// NotABranch are the prefixes under which results of a pull or merge request,
// a fork or a tag are recorded.
var NotABranch = []string{"pull/", "merge-requests/", "fork/", "tag:"}

// NeverDefault reports whether the name cannot be a repository's default branch.
func NeverDefault(name string) bool {
	return slices.ContainsFunc(NotABranch, func(p string) bool { return strings.HasPrefix(name, p) })
}

// ListOptions defines sorting options.
type ListOptions struct {
	SortBy    string // name, created_at, last_scanned_at
	SortOrder string // asc, desc
}

// Repository defines the branch repository interface.
type Repository interface {
	// Create persists a new branch.
	Create(ctx context.Context, branch *Branch) error

	// GetByID retrieves a branch by ID.
	GetByID(ctx context.Context, id shared.ID) (*Branch, error)

	// GetByName retrieves a branch by repository ID and name.
	GetByName(ctx context.Context, repositoryID shared.ID, name string) (*Branch, error)

	// Update updates an existing branch.
	Update(ctx context.Context, branch *Branch) error

	// Delete removes a branch.
	Delete(ctx context.Context, id shared.ID) error

	// List returns branches matching the filter.
	List(ctx context.Context, filter Filter, opts ListOptions, page pagination.Pagination) (pagination.Result[*Branch], error)

	// ListByRepository returns all branches for a repository.
	ListByRepository(ctx context.Context, repositoryID shared.ID) ([]*Branch, error)

	// AttachLastScan reads the last scan of each branch and attaches it
	// (Branch.SetLastScan). List does it itself.
	AttachLastScan(ctx context.Context, branches ...*Branch) error

	// GetDefaultBranch returns the default branch for a repository.
	GetDefaultBranch(ctx context.Context, repositoryID shared.ID) (*Branch, error)

	// SetDefaultBranch sets a branch as the default for a repository and
	// records who did (DefaultSource).
	SetDefaultBranch(ctx context.Context, repositoryID shared.ID, branchID shared.ID, source DefaultSource) error

	// SetDefaultBranchIfNone is SetDefaultBranch in one step for a
	// repository without a default branch; set is false when it has one.
	SetDefaultBranchIfNone(ctx context.Context, repositoryID, branchID shared.ID, source DefaultSource) (set bool, err error)

	// ReplaceDefaultBranch is SetDefaultBranch for an answer of the code
	// host: it never replaces a default an administrator chose. replaced is
	// false then, and when the branch already is the one default.
	ReplaceDefaultBranch(ctx context.Context, repositoryID, branchID shared.ID, source DefaultSource) (replaced bool, err error)

	// RecordHostDefault keeps the default branch the code host names beside
	// the one in use, which a person may have chosen.
	RecordHostDefault(ctx context.Context, repositoryID shared.ID, name string) error

	// Count returns the number of branches matching the filter.
	Count(ctx context.Context, filter Filter) (int64, error)

	// ExistsByName checks if a branch exists by repository ID and name.
	ExistsByName(ctx context.Context, repositoryID shared.ID, name string) (bool, error)

	// CompareBranches compares findings between two branches of the same repository.
	// Returns counts of new, resolved, and common findings (matched by fingerprint).
	CompareBranches(ctx context.Context, tenantID, repositoryID shared.ID, baseBranch, compareBranch string) (*BranchComparison, error)
}

// BranchComparison holds the result of comparing findings between two branches.
type BranchComparison struct {
	BaseBranch       string              `json:"base_branch"`
	CompareBranch    string              `json:"compare_branch"`
	NewFindings      int                 `json:"new_findings"`      // in compare but not in base
	ResolvedFindings int                 `json:"resolved_findings"` // in base but not in compare
	CommonFindings   int                 `json:"common_findings"`   // in both
	NewBySeverity    map[string]int      `json:"new_by_severity"`
	NewItems         []ComparisonFinding `json:"new_items,omitempty"`
}

// ComparisonFinding is a minimal finding representation for comparison results.
type ComparisonFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	FilePath string `json:"file_path,omitempty"`
	Source   string `json:"source"`
}
