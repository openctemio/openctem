package finding

// Compensating controls and priority
// (docs/specs/compensating-controls-and-priority.md): a control on the asset
// counts in the asset risk score only. An organization that relied on the old
// rule keeps it until its end date.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ControlLoweringDates reads the end of an organization's notice period; nil
// means it has none.
type ControlLoweringDates interface {
	ControlLoweringEndsAt(ctx context.Context, tenantID shared.ID) (*time.Time, error)
	// ControlLoweringDue reports that the end date has passed and the open
	// findings are not queued yet.
	ControlLoweringDue(ctx context.Context, tenantID shared.ID) (bool, error)
}

// SetControlLoweringDates wires the notice period. Without it a control never
// lowers a priority.
func (s *PriorityClassificationService) SetControlLoweringDates(d ControlLoweringDates) {
	s.loweringDates = d
}

// controlsMayLower reports whether the organization is still in its notice
// period. A failed read is "no": the finding ranks higher, never lower.
func (s *PriorityClassificationService) controlsMayLower(ctx context.Context, tenantID shared.ID) bool {
	if s.loweringDates == nil {
		return false
	}
	ends, err := s.loweringDates.ControlLoweringEndsAt(ctx, tenantID)
	if err != nil {
		s.logger.Warn("control lowering date lookup failed", "tenant_id", tenantID.String(), "error", err.Error())
		return false
	}
	return ends != nil && time.Now().Before(*ends)
}

// ControlRuleContext marks a recompute of existing findings that runs after
// the end date and before the findings are queued: it already ranks without
// the step down, so it also dates and announces as the control rule does. A
// failed read leaves ctx as it is.
func (s *PriorityClassificationService) ControlRuleContext(ctx context.Context, tenantID shared.ID) context.Context {
	if s.loweringDates == nil {
		return ctx
	}
	due, err := s.loweringDates.ControlLoweringDue(ctx, tenantID)
	if err != nil {
		s.logger.Warn("control lowering date lookup failed", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return ctx
	}
	if !due {
		return ctx
	}
	return scoring.WithControlRule(ctx)
}

// allowControlLowering marks a protected finding whose class a control may
// still lower. A leaked secret never is.
func allowControlLowering(pctx *vulnerability.PriorityContext, f *vulnerability.Finding, mayLower bool) {
	pctx.ControlsMayLower = pctx.IsProtected && mayLower && f.FindingType() != vulnerability.FindingTypeSecret
}

// ControlLoweringImpact is what the end of the notice period does to the
// organization's open findings. Numbers only.
type ControlLoweringImpact struct {
	OpenFindings int `json:"open_findings"`
	// Raised move up at least one priority class; ToP0 and ToP1 are the part
	// of them that lands there.
	Raised int `json:"raised"`
	ToP0   int `json:"to_p0"`
	ToP1   int `json:"to_p1"`
	// DeadlinesCloser get an earlier due date; DueWithin7Days of the raised
	// findings are then due within a week; OverdueAtOnce become overdue by the
	// change and is 0 by construction.
	DeadlinesCloser int `json:"deadlines_closer"`
	DueWithin7Days  int `json:"due_within_7_days"`
	OverdueAtOnce   int `json:"overdue_at_once"`
}

// PreviewControlLowering classifies every open finding of the organization
// with the old and the new rule. Read-only.
func (s *PriorityClassificationService) PreviewControlLowering(ctx context.Context, tenantID shared.ID, deadline DeadlineFor) (*ControlLoweringImpact, error) {
	rules, err := s.ruleRepo.ListActiveByTenant(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("load priority rules: %w", err)
	}
	if s.controlLookup == nil {
		return nil, errors.New("no compensating control lookup")
	}
	lister, ok := s.findingRepo.(controlledFindingLister)
	if !ok {
		return nil, errors.New("the finding store cannot list controlled assets")
	}
	filter := vulnerability.NewFindingFilter().WithTenantID(tenantID)
	filter.Statuses = vulnerability.OpenStatuses()
	open, err := s.findingRepo.Count(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("count open findings: %w", err)
	}
	// Only findings on a controlled asset can move, so only those are read.
	ids, err := lister.ListOpenIDsOnControlledAssets(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list findings on controlled assets: %w", err)
	}

	out := &ControlLoweringImpact{OpenFindings: int(open)}
	var seen PriorityImpact
	now := time.Now().UTC()
	assets := map[shared.ID]*asset.Asset{}
	for len(ids) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		n := min(len(ids), previewFindingPage)
		page, err := s.findingRepo.GetByIDs(ctx, tenantID, ids[:n])
		if err != nil {
			return nil, fmt.Errorf("load open findings: %w", err)
		}
		ids = ids[n:]
		pageAssets, err := s.previewPageAssets(ctx, tenantID, page, assets, &seen)
		if err != nil {
			return nil, err
		}
		contexts, _ := s.enrichAndContextualize(ctx, tenantID, page, pageAssets)
		for _, fc := range contexts {
			if !fc.pctx.IsProtected {
				continue
			}
			tallyControlLowering(out, rules, fc, deadline, now)
		}
	}
	return out, nil
}

// controlledFindingLister is the finding store's read for the counts.
type controlledFindingLister interface {
	ListOpenIDsOnControlledAssets(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// tallyControlLowering compares one finding's class with and without the step
// down.
func tallyControlLowering(out *ControlLoweringImpact, rules []*vulnerability.PriorityOverrideRule, fc findingContext, deadline DeadlineFor, now time.Time) {
	before, after := fc.pctx, fc.pctx
	allowControlLowering(&before, fc.finding, true)
	after.ControlsMayLower = false
	was := vulnerability.CapVersionMatch(fc.finding, classifyContext(rules, before)).Class
	will := vulnerability.CapVersionMatch(fc.finding, classifyContext(rules, after)).Class
	// P0 sorts before P3.
	if will >= was {
		return
	}
	out.Raised++
	switch will {
	case vulnerability.PriorityP0:
		out.ToP0++
	case vulnerability.PriorityP1:
		out.ToP1++
	}
	if deadline == nil {
		return
	}
	old := fc.finding.SLADeadline()
	due := deadline(fc.finding, will, now)
	if old != nil && (due.IsZero() || !due.Before(*old)) {
		due = *old
	} else if !due.IsZero() {
		if old != nil {
			out.DeadlinesCloser++
		}
		if due.Before(now) {
			out.OverdueAtOnce++
		}
	}
	if !due.IsZero() && due.After(now) && due.Before(now.Add(7*24*time.Hour)) {
		out.DueWithin7Days++
	}
}
