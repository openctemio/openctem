package finding

// What reporting findings as fixed would do, read before it is done: a
// person confirms it for their AI application (docs/specs/ai-acts.md).

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// MoveFollowers says what an organization made follow the move of a finding,
// beyond the platform itself.
type MoveFollowers interface {
	// TicketsFollow: the ticket of one of the moved findings changes with it,
	// or the ticket of one of the checked ones gets the result of the check.
	TicketsFollow(ctx context.Context, tenantID shared.ID, moved, checked []*vulnerability.Finding) (bool, error)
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
	// Refused says why the platform or the organization's lifecycle refuses
	// the move, for the findings in progress it refuses.
	Refused map[shared.ID]error
	// What follows, beyond the change itself.
	Checks, Tickets, Automations bool
	// Checked is how many findings get a check at the most: those with a
	// target on the network, up to the limit of one batch.
	Checked int
}

// PlanFix reads ids as BulkFixApplied would with this note, and changes
// nothing. A finding that is missing, or out of the caller's sight, is not in
// the answer.
func (s *FindingActionsService) PlanFix(ctx context.Context, tenantID, userID, note string, ids []string) (*FixPlan, error) {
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
	inProgress := slices.DeleteFunc(slices.Clone(plan.Findings), func(f *vulnerability.Finding) bool {
		return f.Status() != vulnerability.FindingStatusInProgress
	})
	if plan.Refused, err = s.fixRefusals(ctx, tid, uid, inProgress, plan.Mine, note); err != nil {
		return nil, err
	}
	return plan, s.planEffects(ctx, tid, plan)
}

func (s *FindingActionsService) planEffects(ctx context.Context, tid shared.ID, plan *FixPlan) error {
	if len(plan.Findings) == 0 {
		return nil
	}
	assets := make([]shared.ID, 0, len(plan.Findings))
	for _, f := range plan.Findings {
		assets = append(assets, f.AssetID())
	}
	var checked []*vulnerability.Finding
	if s.autoValidator != nil {
		info, err := s.assetRepo.GetDisplayInfoByIDs(ctx, tid, assets)
		if err != nil {
			return fmt.Errorf("read the assets of a fix: %w", err)
		}
		for _, f := range plan.Findings {
			if a, ok := info[f.AssetID()]; ok && validation.IsNetworkAddressable(a.Type) {
				checked = append(checked, f)
			}
		}
		plan.Checks, plan.Checked = len(checked) > 0, min(len(checked), maxAutoValidations)
	}
	var err error
	if plan.Tickets, err = s.followers.TicketsFollow(ctx, tid, plan.Findings, checked); err != nil {
		return err
	}
	plan.Automations, err = s.followers.AutomationsFollow(ctx, tid, plan.Findings)
	return err
}

// fixRefusals decides the claim for each finding, with whose finding it is as
// a fact, and returns the ones refused with the reason. The caller holds
// findings:fix_apply: the routes and the tool require it.
func (s *FindingActionsService) fixRefusals(ctx context.Context, tid, uid shared.ID, findings []*vulnerability.Finding, mine map[shared.ID]bool, note string) (map[shared.ID]error, error) {
	cands, err := s.lifecycleCandidates(ctx, tid)
	if err != nil {
		return nil, err
	}
	actor := personActor(uid, TransitionPermissions{FixApply: true})
	out := map[shared.ID]error{}
	for _, f := range findings {
		facts := transitionFactsOf(f)
		facts.CanClaimFix = mine[f.ID()]
		if err := actionAllowed(ctx, cands, f, facts, actor, vulnerability.FindingStatusFixApplied, note); err != nil {
			out[f.ID()] = err
		}
	}
	return out, nil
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
