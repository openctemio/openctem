package retest

// Retest of many findings at once, from a selection of vulnerabilities
// (docs/architecture/vulnerability-page.md, "Bulk actions"). Each finding
// goes through Request, the same path as "Retest now" on one finding: the
// strategy its provenance allows, the per-finding cooldown, the per-asset
// and per-organization in-flight caps and the request audit. The caller
// resolves the findings inside its own data scope; nothing here widens it.

import (
	"context"
	"errors"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/validation"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MaxBulkRetest bounds the findings one bulk request tries (most urgent
// first); the organization's in-flight cap usually stops it earlier.
const MaxBulkRetest = 50

// Outcomes of one finding in a bulk retest.
const (
	BulkQueued      = "queued"
	BulkInFlight    = "in_flight"
	BulkRateLimited = "rate_limited"
	BulkNotEligible = "not_eligible"
	BulkNoSensor    = "no_sensor"
	BulkNotFound    = "not_found"
	BulkFailed      = "failed"
)

// BulkInput is a bulk retest request.
type BulkInput struct {
	TenantID    shared.ID
	FindingIDs  []shared.ID
	RequestedBy *shared.ID
	Audit       auditapp.AuditContext
}

// ReasonTooSoon is why a retest was not queued when the finding was retested
// a moment ago; the other rate limits have no reason of the finding's own.
const ReasonTooSoon = "too_soon"

// BulkItem is one finding's outcome.
type BulkItem struct {
	FindingID shared.ID
	Outcome   string
	// Reason says why nothing was queued: a reason of Availability or
	// ReasonTooSoon. Empty where the outcome says it all.
	Reason string
	// RetestID is the retest that was queued or, for BulkInFlight, the one
	// that runs already.
	RetestID *shared.ID
}

// BulkResult counts the outcomes.
type BulkResult struct {
	Items  []BulkItem
	Counts map[string]int
}

// RequestMany queues a manual retest of each finding (at most MaxBulkRetest)
// and reports each outcome; one finding's refusal never stops the others.
func (s *Service) RequestMany(ctx context.Context, in BulkInput) BulkResult {
	ids := in.FindingIDs
	if len(ids) > MaxBulkRetest {
		ids = ids[:MaxBulkRetest]
	}
	res := BulkResult{Items: make([]BulkItem, 0, len(ids)), Counts: map[string]int{}}
	for _, id := range ids {
		item := BulkItem{FindingID: id}
		rt, err := s.Request(ctx, RequestInput{
			TenantID: in.TenantID, FindingID: id, Trigger: retestdom.TriggerManual,
			RequestedBy: in.RequestedBy, Audit: in.Audit,
		})
		item.Outcome, item.Reason = bulkOutcome(err), bulkReason(err)
		// The cooldown is looked at first, so a finding whose retest still
		// runs is refused as too soon. The caller is told of that retest.
		if item.Outcome == BulkInFlight || item.Outcome == BulkRateLimited {
			if rt = s.runningRetest(ctx, in.TenantID, id); rt != nil {
				item.Outcome, item.Reason = BulkInFlight, ""
			}
		}
		if rt != nil {
			rid := rt.ID
			item.RetestID = &rid
		}
		if item.Outcome == BulkFailed {
			s.logger.Warn("bulk retest of a finding failed", "finding_id", id.String(), "error", err)
		}
		res.Counts[item.Outcome]++
		res.Items = append(res.Items, item)
	}
	return res
}

// runningRetest is the retest of the finding that is not settled yet, nil when
// there is none. It only makes the answer better, so an error is not one.
func (s *Service) runningRetest(ctx context.Context, tenantID, findingID shared.ID) *retestdom.Retest {
	last, err := s.store.ListByFinding(ctx, tenantID, findingID, 5)
	if err != nil {
		s.logger.Warn("running retest of a finding not read", "finding_id", findingID.String(), "error", err)
		return nil
	}
	for _, rt := range last {
		if rt.Status == retestdom.StatusPending {
			return rt
		}
	}
	return nil
}

// bulkReason is the reason code of a refusal, "" when there is none.
func bulkReason(err error) string {
	if errors.Is(err, retestdom.ErrTooSoon) {
		return ReasonTooSoon
	}
	reason, _, _ := availabilityReason(err)
	return reason
}

// bulkOutcome classifies a Request error.
func bulkOutcome(err error) string {
	switch {
	case err == nil:
		return BulkQueued
	case errors.Is(err, retestdom.ErrInFlight):
		return BulkInFlight
	case errors.Is(err, retestdom.ErrRateLimited):
		return BulkRateLimited
	case errors.Is(err, retestdom.ErrNoSensor), errors.Is(err, retestdom.ErrNoCheckSensor),
		errors.Is(err, retestdom.ErrNoTemplateSensor):
		return BulkNoSensor
	case errors.Is(err, shared.ErrNotFound):
		return BulkNotFound
	case errors.Is(err, retestdom.ErrNotEligible), errors.Is(err, shared.ErrValidation),
		errors.Is(err, validation.ErrTargetRefused):
		return BulkNotEligible
	default:
		return BulkFailed
	}
}
