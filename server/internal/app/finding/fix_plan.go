package finding

// What reporting findings as fixed would do, read before it is done: a
// person confirms it for their AI application (docs/specs/ai-acts.md).

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// MoveFollowers says what an organization made follow the move of a finding,
// beyond the platform itself.
type MoveFollowers interface {
	// TicketsFollow: a linked ticket moves with its finding.
	TicketsFollow(ctx context.Context, tenantID shared.ID) (bool, error)
	// AutomationsFollow: a change of the status of one of the findings
	// starts a live automation; without findings, of any.
	AutomationsFollow(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) (bool, error)
}

// SetMoveFollowers wires what FixPlan reads about tickets and automations.
func (s *FindingActionsService) SetMoveFollowers(f MoveFollowers) { s.followers = f }

// FixPlan is the state of the findings a person wants to report as fixed.
type FixPlan struct {
	// Findings are those the caller may see, in no order.
	Findings []*vulnerability.Finding
	// Mine are the ones the caller may report as fixed by who they are:
	// assignee, member of the assigned group or owner of the asset.
	Mine map[shared.ID]bool
	// What follows, beyond the change itself.
	Checks, Tickets, Automations bool
}

// PlanFix reads ids as BulkFixApplied would, and changes nothing. A finding
// that is missing, or out of the caller's sight, is not in the answer.
func (s *FindingActionsService) PlanFix(ctx context.Context, tenantID, userID string, ids []string) (*FixPlan, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	if s.followers == nil {
		return nil, errors.New("what follows a fix cannot be read: not wired")
	}
	filter, err := s.visibleTo(ctx, tid, vulnerability.NewFindingFilter().WithFindingIDs(ids))
	if err != nil {
		return nil, err
	}
	plan := &FixPlan{}
	for page := 1; ; page++ {
		got, err := s.findingRepo.List(ctx, filter, vulnerability.NewFindingListOptions(), pagination.New(page, fixPageSize))
		if err != nil {
			return nil, fmt.Errorf("failed to list findings: %w", err)
		}
		plan.Findings = append(plan.Findings, got.Data...)
		if len(got.Data) < fixPageSize {
			break
		}
	}
	plan.Mine = s.fixableBy(ctx, tid, uid, plan.Findings)
	return plan, s.planEffects(ctx, tid, plan)
}

func (s *FindingActionsService) planEffects(ctx context.Context, tid shared.ID, plan *FixPlan) error {
	if len(plan.Findings) == 0 {
		return nil
	}
	assets := make([]shared.ID, 0, len(plan.Findings))
	linked := false
	for _, f := range plan.Findings {
		assets = append(assets, f.AssetID())
		linked = linked || len(f.WorkItemURIs()) > 0
	}
	if s.autoValidator != nil {
		info, err := s.assetRepo.GetDisplayInfoByIDs(ctx, tid, assets)
		if err != nil {
			return fmt.Errorf("read the assets of a fix: %w", err)
		}
		for _, a := range info {
			plan.Checks = plan.Checks || validation.IsNetworkAddressable(a.Type)
		}
	}
	var err error
	if linked {
		if plan.Tickets, err = s.followers.TicketsFollow(ctx, tid); err != nil {
			return err
		}
	}
	plan.Automations, err = s.followers.AutomationsFollow(ctx, tid, plan.Findings)
	return err
}

// fixPageSize is how many findings a fix reads at once.
const fixPageSize = 100

// fixableBy returns the findings the person may report as fixed: the ones
// assigned to them or to a group of theirs, or on an asset they own. What
// cannot be read never widens the answer.
func (s *FindingActionsService) fixableBy(ctx context.Context, tid, uid shared.ID, findings []*vulnerability.Finding) map[shared.ID]bool {
	groupIDs, err := s.groupRepo.ListGroupIDsByUser(ctx, tid, uid)
	if err != nil {
		s.logger.Warn("failed to load user groups", "error", err)
	}
	groups := make(map[shared.ID]bool, len(groupIDs))
	for _, id := range groupIDs {
		groups[id] = true
	}
	ids := make([]shared.ID, len(findings))
	for i, f := range findings {
		ids[i] = f.ID()
	}
	assigned, err := s.accessCtrlRepo.BatchListFindingGroupIDs(ctx, tid, ids)
	if err != nil {
		s.logger.Warn("failed to batch load finding groups", "error", err)
		assigned = nil
	}
	owned := s.assetsOwnedBy(ctx, tid, uid, findings)
	out := make(map[shared.ID]bool, len(findings))
	for _, f := range findings {
		out[f.ID()] = s.canMarkFixApplied(uid, groups, assigned, owned, f)
	}
	return out
}
