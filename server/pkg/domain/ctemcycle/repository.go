package ctemcycle

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/attackerprofile"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrScopeSnapshot: an activation's scope snapshot could not be written, so
// the cycle was left in planning.
var ErrScopeSnapshot = errors.New("cycle scope snapshot failed")

// Record is one stored cycle in the shape the API returns.
type Record struct {
	ID          string
	Name        string
	Description string
	Status      string
	StartDate   string
	EndDate     string
	// Charter is always an object ({} when none is stored).
	Charter   map[string]any
	ClosedBy  string
	ClosedAt  *time.Time
	CreatedBy string
	CreatedAt time.Time
	UpdatedAt time.Time
	// CharterEvaluation is the close-time verdict, nil until one is stored.
	CharterEvaluation *CharterEvaluation
	// ScopeAssets counts the distinct assets of the cycle's scope snapshot
	// (0 before activation).
	ScopeAssets int64
	// EvaluationUndecodable is set when a stored evaluation could not be
	// read; CharterEvaluation is then nil.
	EvaluationUndecodable bool
}

// Input is what a create writes. Empty dates are stored as NULL.
type Input struct {
	Name        string
	Description string
	StartDate   string
	EndDate     string
	// Charter is the charter as a JSON object.
	Charter []byte
}

// UpdateInput is what an update writes. A nil Description keeps the stored
// one.
type UpdateInput struct {
	Name        string
	Description *string
	StartDate   string
	EndDate     string
	Charter     []byte
}

// ScopeEntry is one asset in a cycle's scope snapshot, with the asset's
// name, type and criticality (empty when the asset has since been deleted).
type ScopeEntry struct {
	ID               string
	AssetID          string
	ScopeTargetID    string
	IncludedAt       time.Time
	AssetName        string
	AssetType        string
	AssetCriticality string
}

// Repository stores cycles and their child rows (scope snapshot, linked
// attacker profiles). Every method takes the caller's tenant and touches
// only that tenant's cycles; the child tables carry no tenant of their own,
// so each statement on them joins ctem_cycles on the tenant. A cycle of
// another tenant is shared.ErrNotFound.
type Repository interface {
	// List returns one page of the tenant's cycles, newest first, and the
	// tenant's total.
	List(ctx context.Context, tenantID shared.ID, limit, offset int) ([]Record, int64, error)
	Get(ctx context.Context, tenantID, id shared.ID) (Record, error)
	// Exists reports whether the cycle exists in the tenant.
	Exists(ctx context.Context, tenantID, id shared.ID) (bool, error)
	Create(ctx context.Context, tenantID, createdBy shared.ID, in Input) (Record, error)
	// Update rewrites a cycle in planning; shared.ErrNotFound when it is
	// missing or not in planning.
	Update(ctx context.Context, tenantID, id shared.ID, in UpdateInput) (Record, error)
	// Activate moves a planning cycle to active and snapshots its scope in
	// one transaction. services receives the cycle's charter and returns the
	// business service ids that limit the snapshot (none: every asset).
	// shared.ErrNotFound when the cycle is missing or not in planning;
	// ErrScopeSnapshot when the snapshot fails and ErrNoAssets or
	// ErrNoServiceAssets when it would be empty (nothing is changed).
	Activate(ctx context.Context, tenantID, id shared.ID, services func(charter map[string]any) []string) (Record, int64, error)
	// Transition moves a cycle from one status to another; shared.ErrNotFound
	// when it is missing or not in the from status.
	Transition(ctx context.Context, tenantID, id shared.ID, from, to string) (Record, error)
	// ReviewWindow returns the start and end date of a cycle in review;
	// shared.ErrNotFound when it is missing or not in review.
	ReviewWindow(ctx context.Context, tenantID, id shared.ID) (start, end string, err error)
	// Close closes a cycle in review; shared.ErrNotFound when it is missing
	// or not in review. closedBy may be nil.
	Close(ctx context.Context, tenantID, id shared.ID, closedBy *shared.ID) (Record, error)
	// SetScopeRefinementNotes writes the notes into the charter of a cycle
	// in review or closed; shared.ErrNotFound otherwise.
	SetScopeRefinementNotes(ctx context.Context, tenantID, id shared.ID, notes string) (Record, error)
	// MetricsState returns the cycle's status and whether it has success
	// criteria that were never evaluated.
	MetricsState(ctx context.Context, tenantID, id shared.ID) (status string, needsEvaluation bool, err error)
	// ListScope returns the cycle's scope snapshot.
	ListScope(ctx context.Context, tenantID, id shared.ID) ([]ScopeEntry, error)
	// LinkProfiles links the tenant's profiles among profileIDs to the
	// cycle in one statement; ids of other tenants are skipped.
	LinkProfiles(ctx context.Context, tenantID, id shared.ID, profileIDs []shared.ID) error
	// ListProfiles returns the tenant's profiles linked to the cycle.
	ListProfiles(ctx context.Context, tenantID, id shared.ID) ([]attackerprofile.Record, error)
	// UnlinkProfile removes a profile from the cycle; a profile that is not
	// linked, or a cycle of another tenant, changes nothing.
	UnlinkProfile(ctx context.Context, tenantID, id, profileID shared.ID) error
}
