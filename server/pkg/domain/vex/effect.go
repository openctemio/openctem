package vex

import (
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingRef is what deciding a statement's effect needs to know about a
// finding.
type FindingRef struct {
	ID        shared.ID
	AssetID   shared.ID
	ProductID shared.ID
	// Version is the raw version of the finding's package version.
	Version string
	// VulnIDs are the finding's vulnerability ids, upper case: its CVE, CVEs,
	// rule id and typed ids.
	VulnIDs []string
	Status  string
	Source  string
	// ClosureReason and Verification are the finding's closure ("" while
	// open); a statement's closure is verified by vex_statement.
	ClosureReason string
	Verification  string
	// StatementID is the statement the finding carries now (nil: none).
	StatementID *shared.ID
	// VEXAt is when the carried statement was last updated, as recorded.
	VEXAt *time.Time
	// KeptOpen: a person decided to keep the finding open, so a statement
	// does not close it.
	KeptOpen bool
}

// HasVuln reports whether id is one of the finding's vulnerability ids.
func (f *FindingRef) HasVuln(id string) bool {
	for _, v := range f.VulnIDs {
		if strings.EqualFold(v, id) {
			return true
		}
	}
	return false
}

// IsHumanSource reports whether a finding of this source is never closed by
// a statement: a person found it.
func IsHumanSource(source string) bool { return vulnerability.FindingSource(source).IsPersonOwned() }

// closedByStatement reports whether the finding is closed because of the
// statement it carries.
func (f *FindingRef) closedByStatement() bool {
	if f.StatementID == nil {
		return false
	}
	if f.Verification != string(vulnerability.VerificationVEXStatement) {
		return false
	}
	return f.Status == string(vulnerability.FindingStatusFalsePositive) ||
		f.Status == string(vulnerability.FindingStatusResolved)
}

// Effect is what to write on a finding.
type Effect struct {
	FindingID shared.ID
	// OldStatus guards the write: it applies only while the finding still
	// has this status.
	OldStatus string
	// Statement is the governing statement (nil: clear the carried one).
	Statement *Statement
	// NewStatus is set when the status changes. Resolution and the closure
	// go with it ("" clears them on a reopen).
	NewStatus     string
	ClosureReason string
	Verification  string
	Resolution    string
	// RequestFalsePositive asks for a false positive instead of setting it:
	// a not_affected statement never moves the status itself, it opens the
	// pending approval request (actor "vex") a second person decides.
	// ClosureReason and Resolution carry the request's reason and
	// justification; NewStatus stays empty.
	RequestFalsePositive bool
	// HeldByKeepOpen: the statement says fixed and would close the finding,
	// but a person keeps it open; the timeline says so once per choice.
	HeldByKeepOpen bool
}

// BacksRequest reports whether the statement still stands behind a waiting
// false-positive request on the finding.
func BacksRequest(s *Statement) bool { return s != nil && s.Status == StatusNotAffected }

// InForce says which statements count when a waiting request is settled: those
// not expired at Now, without the one being deleted (nil: none is).
type InForce struct {
	Now     time.Time
	Without *shared.ID
}

// WaitingRequest is a waiting false-positive request of a tenant's statement.
type WaitingRequest struct {
	ID        shared.ID
	TenantID  shared.ID
	FindingID shared.ID
}

// EffectResult is what writing effects did, by finding.
type EffectResult struct {
	// Moved: the status changed.
	Moved []shared.ID
	// Requested: a false-positive request was opened.
	Requested []shared.ID
	// Withdrawn: the waiting request was closed, no statement backs it.
	Withdrawn []shared.ID
}

// Changes reports whether the effect moves the status.
func (e *Effect) Changes() bool { return e.NewStatus != "" && e.NewStatus != e.OldStatus }

// Decide returns what statement w (nil: none governs) does to finding f,
// or nil when nothing changes.
//
//   - No statement: a finding that carried one loses it; when that
//     statement had closed it, it reopens (false positive -> new, resolved ->
//     confirmed, the lifecycle's reopen edges).
//   - fixed: an open, non-human finding is resolved as fixed, verified by
//     vex_statement. A finding closed by another statement switches to this
//     one's closure. A finding a person closed, or a human-sourced finding,
//     is annotated only.
//   - not_affected: an open, non-human finding gets a pending false positive
//     request (RequestFalsePositive) and is annotated; the status never
//     moves without a person's approval.
//   - a finding a person keeps open is never closed (HeldByKeepOpen); a false positive request
//     is still made, since a person answers it.
//   - affected / under_investigation: annotate; a finding closed by a
//     statement reopens.
func Decide(f *FindingRef, w *Statement) *Effect {
	e := &Effect{FindingID: f.ID, OldStatus: f.Status, Statement: w}
	byStatement := f.closedByStatement()
	if w == nil {
		if f.StatementID == nil {
			return nil
		}
		if byStatement {
			e.NewStatus = reopenStatus(f.Status)
		}
		return e
	}
	if w.Status.Closes() && !IsHumanSource(f.Source) {
		target, reason := closure(w)
		open := canAutoClose(f.Status) && !f.KeptOpen
		isFP := target == string(vulnerability.FindingStatusFalsePositive)
		switch {
		case isFP && canAutoClose(f.Status):
			e.RequestFalsePositive = true
			e.ClosureReason, e.Resolution = reason, ResolutionText(w)
		case isFP:
			// A false positive is never written by a statement; a finding
			// that is not open work is annotated only.
		case open, byStatement && (f.Status != target || f.ClosureReason != reason):
			e.NewStatus, e.ClosureReason, e.Resolution = target, reason, ResolutionText(w)
			e.Verification = string(vulnerability.VerificationVEXStatement)
		case f.KeptOpen && canAutoClose(f.Status):
			e.HeldByKeepOpen = true
		}
	} else if byStatement {
		e.NewStatus = reopenStatus(f.Status)
	}
	if !e.Changes() && f.StatementID != nil && *f.StatementID == w.ID &&
		f.VEXAt != nil && f.VEXAt.Equal(w.UpdatedAt) {
		return nil
	}
	return e
}

// closure is the status and closure reason statement w gives a finding it
// closes: resolved as fixed, or a false positive for its justification.
func closure(w *Statement) (status, reason string) {
	if w.Status == StatusFixed {
		return string(vulnerability.FindingStatusResolved), string(vulnerability.ClosureReasonFixed)
	}
	return string(vulnerability.FindingStatusFalsePositive),
		string(vulnerability.ClosureReasonFromVEXJustification(w.Justification))
}

func canAutoClose(status string) bool {
	for _, s := range vulnerability.AutoCloseFromStatuses() {
		if string(s) == status {
			return true
		}
	}
	return false
}

func reopenStatus(status string) string {
	if status == string(vulnerability.FindingStatusResolved) {
		return string(vulnerability.FindingStatusConfirmed)
	}
	return string(vulnerability.FindingStatusNew)
}

// ResolutionText is the resolution note of a finding a statement closed.
func ResolutionText(s *Statement) string {
	reason := s.Justification
	if reason == "" {
		reason = "statement"
	}
	return "VEX " + string(s.Status) + ": " + reason + " (statement " + s.ID.String() + ")"
}
