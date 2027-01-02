// Package sensorresult is the domain of sensor results that no command
// stands behind (RFC-040 §5.3, owner decision Q6 (a),
// docs/rfcs/RFC-040-platform-sensor-mutual-distrust.md): the tenant's policy
// for them and the quarantine where they wait for a person to accept or
// discard them.
//
// A sensor report is "bound" when it names a command assigned to the
// submitting sensor and still open; it then behaves as before. A report
// without one is "unsolicited". Collector and CI runner sensors exist to push
// unsolicited results, so theirs are applied with limits (existing assets and
// human-resolved findings are left alone). Any other sensor's unsolicited
// report is quarantined when the tenant's mode is "quarantine", and applied
// with the same limits, plus an audit entry and a metric, when it is "warn".
// A tenant that never saved a mode applies its own trusted sensors' reports
// (warn) and quarantines the others' (Policy.ModeFor).
package sensorresult

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Mode is what happens to an unsolicited report from a sensor whose role may
// not push results on its own (everything but collector and runner).
type Mode string

const (
	// ModeWarn applies the report with the unsolicited limits and records an
	// audit entry and a metric. The mode of every tenant that existed before
	// migration 000317.
	ModeWarn Mode = "warn"
	// ModeQuarantine stores the report for review and applies nothing. The
	// mode of a tenant without a stored policy, i.e. every new tenant.
	ModeQuarantine Mode = "quarantine"
)

// DefaultMode is the mode of a tenant with no stored policy for a sensor
// that is not trusted (a New sensor): its unsolicited reports wait for
// review. The tenant's own trusted sensors get DefaultTrustedMode.
const DefaultMode = ModeQuarantine

// DefaultTrustedMode is the mode of a tenant with no stored policy for its
// own trusted sensors (owner decision 2026-12-17, research note 549 N7): a
// person promoted them, so their results are applied with the unsolicited
// limits, audited and counted, instead of waiting in the quarantine. Saving
// "quarantine" holds every unsolicited report again.
const DefaultTrustedMode = ModeWarn

// ParseMode validates a mode.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeWarn, ModeQuarantine:
		return Mode(s), nil
	}
	return "", fmt.Errorf("%w: mode must be %q or %q", shared.ErrValidation, ModeWarn, ModeQuarantine)
}

// Policy is a tenant's policy for unsolicited sensor results.
type Policy struct {
	TenantID shared.ID
	Mode     Mode
	// AllowAdvisoryEvidence lets a sensor post validation evidence without
	// the validate command assigned to it; the evidence is then recorded as
	// advisory and never changes the finding. Off unless an administrator
	// turns it on.
	AllowAdvisoryEvidence bool
	UpdatedBy             *shared.ID
	UpdatedAt             time.Time
	// Stored is false when the tenant has no policy row: the defaults apply.
	Stored bool
}

// ModeFor is the mode an unsolicited report of one sensor gets: a stored
// policy applies exactly as saved; without one, the organization's own
// trusted sensors get DefaultTrustedMode and every other sensor (New, or
// not the organization's own) DefaultMode.
func (p Policy) ModeFor(trustedOwnSensor bool) Mode {
	if p.Stored {
		return p.Mode
	}
	if trustedOwnSensor {
		return DefaultTrustedMode
	}
	return DefaultMode
}

// Loosens reports whether saving mode and allowAdvisory over before lets
// sensors change more without a job: results applied that were held, or
// advisory evidence accepted that was not.
func Loosens(before Policy, mode Mode, allowAdvisory bool) bool {
	return (mode != ModeQuarantine && before.Mode == ModeQuarantine) || (allowAdvisory && !before.AllowAdvisoryEvidence)
}

// DefaultPolicy is the policy of a tenant with no stored row.
func DefaultPolicy(tenantID shared.ID) Policy {
	return Policy{TenantID: tenantID, Mode: DefaultMode}
}

// Status is a quarantined report's review state.
type Status string

const (
	StatusPending   Status = "pending"
	StatusAccepted  Status = "accepted"
	StatusDiscarded Status = "discarded"
)

// ParseStatus validates a status filter value.
func ParseStatus(s string) (Status, error) {
	switch Status(s) {
	case StatusPending, StatusAccepted, StatusDiscarded:
		return Status(s), nil
	}
	return "", fmt.Errorf("%w: status must be pending, accepted or discarded", shared.ErrValidation)
}

// Reason says why a report was quarantined.
type Reason string

const (
	// ReasonNoCommand: the report named no command, and the sensor's role may
	// not push results on its own.
	ReasonNoCommand Reason = "no_command"
	// ReasonOutOfContract: a report bound to a command carried asset types
	// its tool does not produce (research/27 G12, output-type binding).
	ReasonOutOfContract Reason = "out_of_contract"
	// ReasonLateRun: a late report (its run lost the lease) carried items
	// outside that run's targets or its tool's contract. Never released
	// automatically: only a person accepts it.
	ReasonLateRun Reason = "late_run"
)

// Protocol is the results protocol the report arrived on; it decides how an
// accepted report is applied.
type Protocol string

const (
	ProtocolV1 Protocol = "v1"
	ProtocolV2 Protocol = "v2"
)

// Item is one quarantined report (a v1 request, or one v2 segment).
type Item struct {
	ID         shared.ID
	TenantID   shared.ID
	SensorID   shared.ID
	SensorName string // read side only
	SensorType string
	Protocol   Protocol
	// Route is the ingest route (ctis, sarif, recon, scan, chunk, v2).
	Route string
	// ReportID is the report's own id (v1 metadata.id, v2 report id).
	ReportID string
	// Segment is the v2 segment number; nil for v1.
	Segment       *int
	ToolName      string
	Reason        Reason
	AssetsCount   int
	FindingsCount int
	// Payload is the CTIS report as JSON. Never returned by List.
	Payload     []byte
	PayloadSize int
	Status      Status
	CreatedAt   time.Time
	ReviewedBy  *shared.ID
	ReviewedAt  *time.Time
	// Result is what applying an accepted report did (counts), as JSON.
	Result []byte
	// Again is set by Create when the same content of the same report was
	// already waiting: the item is that one. Not stored.
	Again bool
}

// Applied says whether what a held report contains is stored already.
type Applied string

// The states of Applied.
const (
	// AppliedNo: no accept was ever started.
	AppliedNo Applied = "no"
	// AppliedPossibly: an accept was started and did not say that it ended;
	// part of the report may be stored.
	AppliedPossibly Applied = "possibly"
	// AppliedYes: an accept stored the report.
	AppliedYes Applied = "yes"
)

// The keys of an item's result that say how far accepting it came.
const (
	// ResultApplied is true once the report is stored.
	ResultApplied = "applied"
	// ResultApplyStartedAt is when the first accept was started. The database
	// sets it with the claim, before anything is stored.
	ResultApplyStartedAt = "apply_started_at"
)

// ApplyState reads an item's result: whether the report is stored, and when
// the first accept was started (zero when none was).
func ApplyState(result []byte) (Applied, time.Time) {
	var m struct {
		Applied   bool      `json:"applied"`
		StartedAt time.Time `json:"apply_started_at"`
	}
	if len(result) == 0 || string(result) == "null" {
		return AppliedNo, time.Time{}
	}
	if err := json.Unmarshal(result, &m); err != nil {
		return AppliedPossibly, time.Time{}
	}
	if m.Applied {
		return AppliedYes, m.StartedAt
	}
	return AppliedPossibly, m.StartedAt
}

// Applied says whether the item's report is stored already.
func (i *Item) Applied() Applied {
	if i.Status == StatusAccepted {
		return AppliedYes
	}
	a, _ := ApplyState(i.Result)
	return a
}

// EntryFor builds the audit entry of a review, knowing whether the report is
// stored already.
type EntryFor func(applied Applied) (*audit.AuditLog, error)

// Limits bound what one tenant and one sensor may park in the quarantine, so
// a stolen key cannot fill the database through it.
type Limits struct {
	MaxPendingPerTenant int
	MaxPendingPerSensor int
	// MaxPendingBytesPerTenant caps the payload bytes a tenant's pending
	// items hold together: pending items are kept until someone reviews
	// them, so the item count alone (MaxPendingPerTenant x MaxPayloadBytes)
	// would let one tenant hold gigabytes.
	MaxPendingBytesPerTenant int64
	// MaxPayloadBytes is the largest report kept; a larger one is refused.
	MaxPayloadBytes int
}

// DefaultLimits are the quarantine bounds.
func DefaultLimits() Limits {
	return Limits{MaxPendingPerTenant: 1000, MaxPendingPerSensor: 200, MaxPayloadBytes: 16 << 20,
		MaxPendingBytesPerTenant: 512 << 20}
}

// ListFilter selects quarantined items.
type ListFilter struct {
	Status   Status // "" = every status
	SensorID *shared.ID
	Page     int
	PerPage  int
}

// Errors.
var (
	ErrNotFound = shared.NewDomainError("NOT_FOUND", "quarantined result not found", shared.ErrNotFound)
	// ErrAlreadyReviewed: the item was accepted or discarded already.
	ErrAlreadyReviewed = shared.NewDomainError("CONFLICT", "quarantined result was already reviewed", shared.ErrConflict)
	// ErrBeingApplied: another accept of the item is applying it now.
	ErrBeingApplied = shared.NewDomainError("CONFLICT", "quarantined result is being applied", shared.ErrConflict)
	// ErrFull: the tenant's or the sensor's quarantine is at its limit, or
	// the report is larger than the quarantine keeps.
	ErrFull = shared.NewDomainError("RESULTS_QUARANTINE_FULL", "the results quarantine is full; the report was refused", shared.ErrValidation)
)

// HeldGroup is the (tenant, sensor, tool) a set of held items shares.
type HeldGroup struct {
	TenantID shared.ID
	SensorID shared.ID
	ToolName string
}

// HeldRef is a pending item without its payload.
type HeldRef struct {
	ID        shared.ID
	CreatedAt time.Time
}

// Repository stores the policy and the quarantine.
type Repository interface {
	// GetPolicy returns the tenant's stored policy, or DefaultPolicy with
	// Stored false when there is none.
	GetPolicy(ctx context.Context, tenantID shared.ID) (Policy, error)
	// SavePolicy upserts the tenant's policy and writes entry (nil for none)
	// in the same transaction.
	SavePolicy(ctx context.Context, p *Policy, entry *audit.AuditLog) error

	// Create stores an item unless the limits are reached (ErrFull). Jobs on
	// ctx (durablejob.WithEnqueue) are queued with it, unless it was held
	// already (Again).
	Create(ctx context.Context, item *Item, limits Limits) error
	// List returns a page of items without their payloads, newest first.
	List(ctx context.Context, tenantID shared.ID, f ListFilter) ([]Item, int, error)
	// Get returns one item with its payload.
	Get(ctx context.Context, tenantID, id shared.ID) (*Item, error)
	// Review moves a pending item to accepted or discarded (and clears an
	// apply claim). ErrAlreadyReviewed
	// when it is not pending any more. Discarding drops the payload.
	// by is nil for a release by the platform itself (auto-release). The
	// entry (nil for none) is written in the same transaction: both or neither.
	Review(ctx context.Context, tenantID, id shared.ID, to Status, by *shared.ID, entry EntryFor) error
	// ClaimForApply marks a pending item as being applied (it stays
	// pending until the apply succeeds). ErrAlreadyReviewed when it is not
	// pending, ErrBeingApplied when another accept holds a fresh claim. It
	// returns the item's result as earlier accepts left it (ApplyState).
	ClaimForApply(ctx context.Context, tenantID, id shared.ID) (result []byte, err error)
	// ReleaseApply drops the claim of a failed apply: the item can be
	// accepted again.
	ReleaseApply(ctx context.Context, tenantID, id shared.ID) error
	// SetResult stores what applying an item did, beside when it was started.
	SetResult(ctx context.Context, tenantID, id shared.ID, result []byte) error
	// PendingOutOfContractGroups lists the (tenant, sensor, tool) groups
	// that hold pending out-of-contract items created after notBefore and
	// not being applied, for an ACTIVE sensor of that tenant. tenantID and
	// sensorID narrow the listing when set. A platform maintenance read:
	// it returns ids and names only, never a payload.
	PendingOutOfContractGroups(ctx context.Context, notBefore time.Time, tenantID, sensorID *shared.ID, limit int) ([]HeldGroup, error)
	// PendingInGroup lists up to limit pending out-of-contract item refs of
	// one group created after notBefore, oldest first, after the cursor
	// (afterCreated, afterID; zero values start from the beginning).
	PendingInGroup(ctx context.Context, g HeldGroup, notBefore, afterCreated time.Time, afterID shared.ID, limit int) ([]HeldRef, error)
	// PurgeReviewed deletes reviewed items older than the cutoff.
	PurgeReviewed(ctx context.Context, before time.Time) (int, error)
}
