package cirun

import (
	"context"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// New repositories of an all_repositories trust configuration: projects seen
// for the first time and projects or groups an administrator blocked. A new
// project is accepted automatically (an approved row decided by
// DecidedAutomatic) unless the configuration holds new projects
// (Rules.HoldsNewRepositories): then it is pending until an administrator
// approves it, and approved ones join the configuration's Repositories or
// Owners.

// Kinds of a new repository row.
const (
	NewRepoProject = "project"
	NewRepoGroup   = "group"
)

// States of a new repository row. An approved project keeps its row (not
// listed) so its first admitted run must carry the ids that were seen.
const (
	NewRepoPending  = "pending"
	NewRepoBlocked  = "blocked"
	NewRepoApproved = "approved"
)

// DecidedAutomatic is the decided_by of a project accepted automatically
// (never an e-mail address or a user id, which a person's decision records).
const DecidedAutomatic = "automatic"

// Decision actions.
const (
	DecisionApprove = "approve"
	DecisionBlock   = "block"
	DecisionUnblock = "unblock"
)

// MaxPendingRepositories bounds the pending projects kept per configuration
// (any user of the instance can create projects).
const MaxPendingRepositories = 500

// MaxPendingPerGroup bounds the pending projects kept per top-level group, so
// one user who creates many projects or personal namespaces cannot fill the
// configuration's list and push out everyone else's.
const MaxPendingPerGroup = 25

// MaxAcceptedRepositories and MaxAcceptedPerGroup bound the projects
// recorded as accepted automatically per configuration and per top-level
// group. Past either a new project waits for an administrator like one under
// a configuration that holds new projects. A project whose jobs ran before
// goes on.
const (
	MaxAcceptedRepositories = 2000
	MaxAcceptedPerGroup     = 500
)

// MaxDecisionItems bounds one decision.
const MaxDecisionItems = 100

// NewRepository is one pending or blocked row.
type NewRepository struct {
	Kind  string
	Name  string
	Group string
	State string
	// ProjectID, NamespacePath and NamespaceID are the verified token claims
	// of the first sighting (a project row; empty for a group). Approving the
	// project binds it to them, and a block follows the project id.
	ProjectID     string
	NamespacePath string
	NamespaceID   string
	FirstSeen     time.Time
	LastSeen      time.Time
	Count         int64
	DecidedBy     string
	DecidedAt     *time.Time
	// SeenAs, on a blocked row: the path the project (the top-level name the
	// group) last asked under, when it is not Name.
	SeenAs string
}

// Automatic reports whether the row is a project accepted automatically.
func (n NewRepository) Automatic() bool {
	return n.State == NewRepoApproved && n.DecidedBy == DecidedAutomatic
}

// NewRepositoryItem names one project (full path) or group.
type NewRepositoryItem struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Group is the item's top-level group.
func (i NewRepositoryItem) Group() string {
	g, _, _ := strings.Cut(i.Name, "/")
	return g
}

// NewRepositoryDecision is one administrator decision on several items.
type NewRepositoryDecision struct {
	Action string
	Items  []NewRepositoryItem
}

// Sighting is a project seen for the first time, from verified claims.
type Sighting struct {
	Group         string
	Project       string
	ProjectID     string
	NamespacePath string
	NamespaceID   string
}

// MaxKnownIDsPerBlock bounds the project ids and the namespace ids a blocked
// group remembers (each): any user of the instance can create projects. Past
// it the group is still matched by its name and the ids it has.
const MaxKnownIDsPerBlock = 1000

// RepositoryBlock is the block that refuses a sighting (the zero value: none
// does).
type RepositoryBlock struct {
	Kind string
	// Name is the path or group the administrator blocked.
	Name string
	// Learn: the sighting tells the block something new (an id, or the path
	// it is under now); LearnBlocked records it.
	Learn bool
}

// Blocked reports whether a block refuses the sighting.
func (b RepositoryBlock) Blocked() bool { return b.Name != "" }

// Outcomes of recording a sighting.
const (
	SightingRecorded  = "recorded"
	SightingGroupFull = "group_full"
	SightingListFull  = "list_full"
	// SightingAccepted: the project was accepted automatically now (a new
	// row, or a pending row of the first sighting approved).
	SightingAccepted = "accepted"
	// SightingKnown: the project was already accepted.
	SightingKnown = "known"
	// SightingBlocked: the project was blocked meanwhile; nothing changed.
	SightingBlocked = "blocked"
	// SightingIDMismatch: the project has a row bound to another project id
	// (Acceptance.ProjectID); nothing changed, the caller refuses the job.
	SightingIDMismatch = "id_mismatch"
)

// Acceptance is what AcceptRepository did.
type Acceptance struct {
	// Outcome is SightingAccepted, SightingKnown, SightingBlocked,
	// SightingIDMismatch, SightingGroupFull or SightingListFull.
	Outcome string
	// RanBefore, with SightingGroupFull or SightingListFull: a pipeline of the
	// configuration already ran with this project id, so the project is not
	// new.
	RanBefore bool
	// ProjectID is the project id the accepted row is bound to: the id of
	// its first sighting. Empty when nothing was recorded.
	ProjectID string
	// FirstOfGroup: the project's group had no row before.
	FirstOfGroup bool
}

// NewRepositoryStore keeps the new repositories.
type NewRepositoryStore interface {
	// NewRepositoryBlocked finds the block that refuses a sighting: a blocked
	// project by its path or its project id; a blocked group by its name (the
	// one it was blocked with, or has now), the project's namespace id, or
	// the project id when the project was seen in the group. listed: an
	// administrator listed the project by this path, so having been in a
	// blocked group before does not refuse it. Empty ids match nothing.
	NewRepositoryBlocked(ctx context.Context, tenantID, configID shared.ID, s Sighting, listed bool) (RepositoryBlock, error)
	// LearnBlocked records on the block what a refused sighting tells: the
	// project id of a blocked path that had none, a group's further ids, and
	// the path either is under now.
	LearnBlocked(ctx context.Context, tenantID, configID shared.ID, b RepositoryBlock, s Sighting) error
	// ForgetBlockedIDs drops the ids of the configuration's blocks (its
	// issuer changed: they name other projects there). Paths stay blocked.
	ForgetBlockedIDs(ctx context.Context, tenantID, configID shared.ID) error
	// RecordPendingRepository records a sighting; outcome is one of the
	// Sighting* values, firstOfGroup is true when the group had no row.
	RecordPendingRepository(ctx context.Context, tenantID, configID shared.ID, s Sighting, at time.Time) (outcome string, firstOfGroup bool, err error)
	// ApprovedProjectID is the project id an approved project was seen with
	// ("" and false when the project has no approved row).
	ApprovedProjectID(ctx context.Context, tenantID, configID shared.ID, project string) (string, bool, error)
	ListNewRepositories(ctx context.Context, tenantID, configID shared.ID) ([]NewRepository, error)
	ApplyNewRepositoryDecision(ctx context.Context, tenantID, configID shared.ID, d NewRepositoryDecision, by string, at time.Time) error
	// AcceptRepository records a project as accepted automatically
	// (approved, decided by DecidedAutomatic) with the ids of its first
	// sighting: a pending or an earlier approved row keeps the ids it has,
	// a new row takes the sighting's. Never called for a blocked project.
	AcceptRepository(ctx context.Context, tenantID, configID shared.ID, s Sighting, at time.Time) (Acceptance, error)
	// AcceptedRepositories lists the project paths accepted automatically
	// whose group is not blocked.
	AcceptedRepositories(ctx context.Context, tenantID, configID shared.ID) ([]string, error)
	// RepositoryAccepted reports whether the project is accepted
	// automatically and its group is not blocked.
	RepositoryAccepted(ctx context.Context, tenantID, configID shared.ID, project string) (bool, error)
}
