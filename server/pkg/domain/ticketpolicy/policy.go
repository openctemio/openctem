// Package ticketpolicy decides which findings the automatic ticket path files
// as tracker issues on one integration (docs/architecture/ticket-create-policy.md).
//
// The policy is a noise filter, not a security control: it can only hold a
// finding back. Every create it lets through still passes the outbound
// (egress / TLP) gate.
package ticketpolicy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// MaxDailyCap bounds the daily cap (the DB check agrees).
const MaxDailyCap = 10000

// Policy is one integration's "create issues automatically when" rule:
// severity >= MinSeverity OR priority class >= MinPriorityClass OR (KEV and
// AlwaysKEV). A finding must also be open and have reached CreateFromStatus.
type Policy struct {
	MinSeverity      vulnerability.Severity `json:"min_severity"`
	MinPriorityClass string                 `json:"min_priority_class"` // "" = not used
	AlwaysKEV        bool                   `json:"always_kev"`
	DailyCap         int                    `json:"daily_cap"` // 0 = no cap
	// CreateFromStatus is the first workflow status at which the automatic
	// path files the issue (one of CreateFromStatuses). "new", the default,
	// files it as soon as the finding is found; a later status makes the
	// finding wait (ReasonWaitingStatus) until it gets there.
	CreateFromStatus vulnerability.FindingStatus `json:"create_from_status"`
	// UpdatedAt is zero when the integration has no stored policy (defaults).
	UpdatedAt time.Time  `json:"updated_at,omitzero"`
	UpdatedBy *shared.ID `json:"-"`
}

// Default is the policy of an integration that has none stored.
func Default() Policy {
	return Policy{
		MinSeverity: vulnerability.SeverityMedium, MinPriorityClass: "P2", AlwaysKEV: true, DailyCap: 200,
		CreateFromStatus: vulnerability.FindingStatusNew,
	}
}

// CreateFromStatuses are the statuses a policy may create from, in workflow
// order. fix_applied is not offered: a fix is claimed by then.
func CreateFromStatuses() []vulnerability.FindingStatus {
	return []vulnerability.FindingStatus{
		vulnerability.FindingStatusNew, vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress,
	}
}

// fromStatus is CreateFromStatus with "" read as new (a policy stored before
// the field existed, or a request that leaves it out).
func (p Policy) fromStatus() vulnerability.FindingStatus {
	if p.CreateFromStatus == "" {
		return vulnerability.FindingStatusNew
	}
	return p.CreateFromStatus
}

// AllowedStatuses lists the stored statuses that have reached the policy's
// CreateFromStatus, in workflow order; nil when every open status does
// (create from new). Pentest drafts and findings in review come before new.
func (p Policy) AllowedStatuses() []string {
	from := p.fromStatus()
	if from == vulnerability.FindingStatusNew {
		return nil
	}
	order := vulnerability.ActiveFindingStatuses() // new, confirmed, in_progress, fix_applied
	i := slices.Index(order, from)
	if i < 0 {
		return nil
	}
	out := make([]string, 0, len(order)-i)
	for _, s := range order[i:] {
		out = append(out, string(s))
	}
	return out
}

// StatusReached reports whether a finding in status has reached the
// policy's CreateFromStatus.
func (p Policy) StatusReached(status string) bool {
	allowed := p.AllowedStatuses()
	if allowed == nil {
		return true
	}
	return slices.Contains(allowed, strings.ToLower(strings.TrimSpace(status)))
}

// severities is the policy scale, most severe first.
var severities = []vulnerability.Severity{
	vulnerability.SeverityCritical, vulnerability.SeverityHigh, vulnerability.SeverityMedium,
	vulnerability.SeverityLow, vulnerability.SeverityInfo,
}

var classes = []string{"P0", "P1", "P2", "P3"}

// Normalize trims and lower/upper-cases the fields.
func (p Policy) Normalize() Policy {
	p.MinSeverity = vulnerability.Severity(strings.ToLower(strings.TrimSpace(string(p.MinSeverity))))
	p.MinPriorityClass = strings.ToUpper(strings.TrimSpace(p.MinPriorityClass))
	p.CreateFromStatus = vulnerability.FindingStatus(strings.ToLower(strings.TrimSpace(string(p.CreateFromStatus))))
	if p.CreateFromStatus == "" {
		p.CreateFromStatus = vulnerability.FindingStatusNew
	}
	return p
}

// Validate reports a shared.ErrValidation for a policy that cannot be stored.
func (p Policy) Validate() error {
	if !slices.Contains(severities, p.MinSeverity) {
		return fmt.Errorf("%w: min_severity must be one of critical, high, medium, low, info", shared.ErrValidation)
	}
	if p.MinPriorityClass != "" && !slices.Contains(classes, p.MinPriorityClass) {
		return fmt.Errorf("%w: min_priority_class must be empty or one of P0, P1, P2, P3", shared.ErrValidation)
	}
	if p.DailyCap < 0 || p.DailyCap > MaxDailyCap {
		return fmt.Errorf("%w: daily_cap must be between 0 and %d", shared.ErrValidation, MaxDailyCap)
	}
	if !slices.Contains(CreateFromStatuses(), p.fromStatus()) {
		return fmt.Errorf("%w: create_from_status must be one of new, confirmed, in_progress", shared.ErrValidation)
	}
	return nil
}

// AllowedSeverities lists the stored severity values that pass on their own.
// "none" is reported inside info, so an info floor lets it through.
func (p Policy) AllowedSeverities() []string {
	out := []string{}
	for _, s := range severities {
		out = append(out, string(s))
		if s == vulnerability.SeverityInfo {
			out = append(out, string(vulnerability.SeverityNone))
		}
		if s == p.MinSeverity {
			break
		}
	}
	return out
}

// AllowedClasses lists the priority classes that pass on their own (none
// when the class floor is not used).
func (p Policy) AllowedClasses() []string {
	if p.MinPriorityClass == "" {
		return nil
	}
	i := slices.Index(classes, p.MinPriorityClass)
	if i < 0 {
		return nil
	}
	return slices.Clone(classes[:i+1])
}

// Signals are the finding facts the policy reads.
type Signals struct {
	Severity      string
	PriorityClass string
	InKEV         bool
	Open          bool
	// Status is the finding's workflow status (for CreateFromStatus).
	Status string
	// Held: the finding is held until it is checked
	// (docs/architecture/held-findings.md); no ticket is created for it.
	Held bool
}

// SignalsOf reads the signals of a finding.
func SignalsOf(f *vulnerability.Finding) Signals {
	s := Signals{Severity: string(f.Severity()), InKEV: f.IsInKEV(), Open: f.Status().IsOpen(), Held: f.HeldNow(), Status: string(f.Status())}
	if c := f.PriorityClass(); c != nil {
		s.PriorityClass = string(*c)
	}
	return s
}

// Verdict is the outcome of one evaluation.
type Verdict struct {
	Pass bool `json:"pass"`
	// Reason is why the finding passes ("severity", "priority_class", "kev")
	// or why it is held ("not_open", "held", "below_threshold",
	// "waiting_status").
	Reason string `json:"reason"`
}

// Evaluate applies the policy to one finding's signals. A finding that would
// pass but has not reached CreateFromStatus yet waits (ReasonWaitingStatus);
// one below the thresholds is below_threshold whatever its status.
func (p Policy) Evaluate(s Signals) Verdict {
	v := p.evaluateThresholds(s)
	if v.Pass && !p.StatusReached(s.Status) {
		return Verdict{Reason: ReasonWaitingStatus}
	}
	return v
}

func (p Policy) evaluateThresholds(s Signals) Verdict {
	if !s.Open {
		return Verdict{Reason: "not_open"}
	}
	// A held finding waits (a hold re-checked when the finding changes): it
	// is ticketed once it is checked, if it passes then.
	if s.Held {
		return Verdict{Reason: VerdictHeld}
	}
	sev := strings.ToLower(strings.TrimSpace(s.Severity))
	if slices.Contains(p.AllowedSeverities(), sev) {
		return Verdict{Pass: true, Reason: "severity"}
	}
	if s.PriorityClass != "" && slices.Contains(p.AllowedClasses(), strings.ToUpper(s.PriorityClass)) {
		return Verdict{Pass: true, Reason: "priority_class"}
	}
	if p.AlwaysKEV && s.InKEV {
		return Verdict{Pass: true, Reason: "kev"}
	}
	return Verdict{Reason: ReasonBelowThreshold}
}

// VerdictHeld is the verdict reason of a held finding; its ticket hold is
// stored as below_threshold with this detail.
const VerdictHeld = "held"

// Hold reasons (the DB check agrees).
const (
	ReasonBelowThreshold = "below_threshold"
	ReasonDailyCap       = "daily_cap"
	ReasonCreateFailed   = "create_failed"
	// ReasonWaitingStatus: the finding passes the thresholds but has not
	// reached the policy's CreateFromStatus; its detail is that status.
	ReasonWaitingStatus = "waiting_status"
)

// HoldFor is the stored hold reason and detail of a verdict that did not
// pass (not for not_open, which is never stored).
func (p Policy) HoldFor(v Verdict) (reason, detail string) {
	if v.Reason == ReasonWaitingStatus {
		return ReasonWaitingStatus, string(p.fromStatus())
	}
	return ReasonBelowThreshold, v.Reason
}

// Hold is a finding the automatic path held back on one integration.
type Hold struct {
	TenantID      shared.ID `json:"-"`
	IntegrationID shared.ID `json:"integration_id"`
	FindingID     shared.ID `json:"finding_id"`
	Reason        string    `json:"reason"`
	Detail        string    `json:"detail,omitempty"`
	HeldAt        time.Time `json:"held_at"`
	CheckedAt     time.Time `json:"checked_at"`
}

// Candidate is a hold due for re-evaluation, with the finding's signals and
// the integration's policy (Default when none is stored).
type Candidate struct {
	Hold
	Signals Signals
	Linked  bool // the finding already has an active issue on this integration
	Policy  Policy
}

// Stats are the counts shown next to a policy.
type Stats struct {
	HeldByReason map[string]int `json:"held_by_reason"`
	CreatedToday int            `json:"created_today"`
}

// Preview is what a policy would do: over the findings first seen in the
// last 30 days, and over the current holds.
type Preview struct {
	Last30DaysTotal int `json:"last_30_days_total"`
	Last30DaysPass  int `json:"last_30_days_pass"`
	HeldNow         int `json:"held_now"`
	HeldWouldPass   int `json:"held_would_pass"`
}

// Repository stores policies, holds and the daily counter. Every method is
// tenant-scoped except the system-wide due-hold listing and the purge.
type Repository interface {
	Get(ctx context.Context, tenantID, integrationID shared.ID) (Policy, error)
	Save(ctx context.Context, tenantID, integrationID shared.ID, p Policy) (Policy, error)
	Stats(ctx context.Context, tenantID, integrationID shared.ID) (Stats, error)
	Preview(ctx context.Context, tenantID, integrationID shared.ID, p Policy) (Preview, error)

	PutHold(ctx context.Context, h Hold) error
	DeleteHold(ctx context.Context, tenantID, integrationID, findingID shared.ID) error
	DeleteFindingHolds(ctx context.Context, tenantID, findingID shared.ID) error
	ListFindingHolds(ctx context.Context, tenantID, findingID shared.ID) ([]Hold, error)
	// DueHolds lists holds to re-check across tenants: the finding changed
	// since the last check, a capped hold on a new UTC day, or a failed
	// create older than retryAfter. Highest severity first.
	DueHolds(ctx context.Context, limit int, retryAfter time.Duration) ([]Candidate, error)
	// WaitingHolds lists the tenant's waiting_status holds of these findings
	// (a status change re-checks them at once).
	WaitingHolds(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) ([]Candidate, error)

	// LockFinding serializes everything that files an issue for one finding on
	// one integration: the workflow path, a person's create and the hold
	// release job. It blocks until the finding is free (or ctx ends) and
	// returns the function that frees it; call that when the create and its
	// bookkeeping are done. The lock is tenant-keyed, so it never couples two
	// tenants.
	LockFinding(ctx context.Context, tenantID, integrationID, findingID shared.ID) (unlock func(), err error)

	// Reserve takes one slot of today's cap; false when the cap is reached.
	// A cap of 0 always succeeds and counts nothing.
	Reserve(ctx context.Context, tenantID, integrationID shared.ID, dailyCap int) (bool, error)
	// Release gives a reserved slot back (the create failed).
	Release(ctx context.Context, tenantID, integrationID shared.ID) error
	PurgeDaily(ctx context.Context, olderThan time.Duration) (int64, error)
}
