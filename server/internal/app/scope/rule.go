package scope

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/metrics"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/group"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// RuleBroadcaster broadcasts scope rule membership change events via WebSocket.
type RuleBroadcaster interface {
	BroadcastScopeChange(channel string, data any, tenantID string)
}

// RuleService handles scope rule business operations.
type RuleService struct {
	tagRules    TagRulesInvalidator
	acRepo      accesscontrol.Repository
	groupRepo   group.Repository
	agValidator assetGroupValidator
	agReader    assetGroupReader
	broadcaster RuleBroadcaster
	delegation  *datascope.Enforcer
	logger      *logger.Logger
}

// SetScopeDelegationCap wires the D13 cap: a scope rule adds every matching
// asset, now and later, so only a caller whose own scope is unrestricted
// may create or change one (research doc 15 L-09).
func (s *RuleService) SetScopeDelegationCap(e *datascope.Enforcer) { s.delegation = e }

// ErrRuleNeedsFullScope: a restricted caller cannot create or change a
// scope rule.
var ErrRuleNeedsFullScope = fmt.Errorf("%w: scope rules can add any matching asset; only someone who sees every asset can create or change them", shared.ErrForbidden)

// checkRuleDelegation refuses a caller whose own data scope is restricted.
func (s *RuleService) checkRuleDelegation(ctx context.Context, tenantID shared.ID) error {
	if s.delegation == nil {
		return nil
	}
	_, unrestricted, err := s.delegation.Delegable(ctx, tenantID, nil)
	if err != nil {
		return err
	}
	if !unrestricted {
		return ErrRuleNeedsFullScope
	}
	return nil
}

// assetGroupValidator validates that asset group IDs belong to a specific tenant.
type assetGroupValidator interface {
	ValidateAssetGroupsBelongToTenant(ctx context.Context, tenantID shared.ID, assetGroupIDs []shared.ID) error
}

// NewRuleService creates a new RuleService.
func NewRuleService(
	acRepo accesscontrol.Repository,
	groupRepo group.Repository,
	log *logger.Logger,
) *RuleService {
	return &RuleService{
		acRepo:    acRepo,
		groupRepo: groupRepo,
		logger:    log.With("service", "scope_rule"),
	}
}

// SetAssetGroupValidator sets the validator for cross-tenant asset group validation.
// The AccessControlRepository implements this interface.
func (s *RuleService) SetAssetGroupValidator(v assetGroupValidator) {
	s.agValidator = v
}

// assetGroupReader names the asset groups an asset of tenantID is in.
type assetGroupReader interface {
	ListAssetGroupIDsOfAsset(ctx context.Context, tenantID, assetID shared.ID) ([]shared.ID, error)
}

// SetAssetGroupReader wires what EvaluateAsset reads when its caller does not
// know the asset groups of the asset.
func (s *RuleService) SetAssetGroupReader(r assetGroupReader) { s.agReader = r }

// errNoAssetGroupReader: the asset groups of an asset cannot be read.
var errNoAssetGroupReader = errors.New("no asset group reader")

// ruleFailure logs and counts a step that failed. The caller removes nothing
// that depends on it; a later pass tries again.
func (s *RuleService) ruleFailure(step, msg string, err error, args ...any) error {
	metrics.TeamRuleFailuresTotal.WithLabelValues(step).Inc()
	s.logger.Error(msg, append(args, "error", err)...)
	return fmt.Errorf("%s: %w", msg, err)
}

// SetBroadcaster sets the WebSocket broadcaster for real-time UI updates.
func (s *RuleService) SetBroadcaster(b RuleBroadcaster) {
	s.broadcaster = b
}

// RuleEvaluatorFunc is the callback type for scope rule evaluation.
// Used by AssetService to trigger evaluation when asset tags change.
// assetGroupIDs nil = not known, the evaluator reads them.
type RuleEvaluatorFunc func(ctx context.Context, tenantID, assetID shared.ID, tags []string, assetGroupIDs []shared.ID) error

// RuleGroupReconcilerFunc is the callback type for asset group membership changes.
// Called when assets are added/removed from an asset group of tenantID.
type RuleGroupReconcilerFunc func(ctx context.Context, tenantID, assetGroupID shared.ID)

// CreateRuleInput represents the input for creating a scope rule.
type CreateRuleInput struct {
	GroupID            string   `json:"-"`
	TenantID           string   `json:"-"`
	Name               string   `json:"name" validate:"required,min=2,max=200"`
	Description        string   `json:"description" validate:"max=1000"`
	RuleType           string   `json:"rule_type" validate:"required,oneof=tag_match asset_group_match"`
	MatchTags          []string `json:"match_tags"`
	MatchLogic         string   `json:"match_logic" validate:"omitempty,oneof=any all"`
	MatchAssetGroupIDs []string `json:"match_asset_group_ids"`
	OwnershipType      string   `json:"ownership_type" validate:"omitempty,oneof=primary secondary stakeholder informed"`
	Priority           int      `json:"priority"`
}

// CreateRule creates a new scope rule and runs initial reconciliation.
func (s *RuleService) CreateRule(ctx context.Context, input CreateRuleInput, createdBy string) (*accesscontrol.ScopeRule, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	defer s.tagRulesChanged(tenantID)
	groupID, err := shared.IDFromString(input.GroupID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid group id", shared.ErrValidation)
	}
	if err := s.checkRuleDelegation(ctx, tenantID); err != nil {
		return nil, err
	}

	// Verify group exists, belongs to tenant, and is active
	grp, err := s.groupRepo.GetByTenantAndID(ctx, tenantID, groupID)
	if err != nil {
		return nil, fmt.Errorf("%w: group not found", shared.ErrValidation)
	}
	if grp.TenantID() != tenantID {
		return nil, fmt.Errorf("%w: group not found", shared.ErrValidation)
	}
	if !grp.IsActive() {
		return nil, fmt.Errorf("%w: group is not active", shared.ErrValidation)
	}

	// Check max rules per group (count ALL rules, no filter)
	count, err := s.acRepo.CountScopeRules(ctx, tenantID, groupID, accesscontrol.ScopeRuleFilter{})
	if err != nil {
		return nil, fmt.Errorf("failed to count scope rules: %w", err)
	}
	if count >= int64(accesscontrol.MaxScopeRulesPerGroup) {
		return nil, fmt.Errorf("%w: maximum %d scope rules per group", shared.ErrValidation, accesscontrol.MaxScopeRulesPerGroup)
	}

	var createdByID *shared.ID
	if createdBy != "" {
		id, err := shared.IDFromString(createdBy)
		if err == nil {
			createdByID = &id
		}
	}

	ruleType := accesscontrol.ScopeRuleType(input.RuleType)
	rule, err := accesscontrol.NewScopeRule(tenantID, groupID, input.Name, ruleType, createdByID)
	if err != nil {
		return nil, err
	}

	if input.Description != "" {
		rule.UpdateDescription(input.Description)
	}
	if input.Priority != 0 {
		rule.SetPriority(input.Priority)
	}

	ownershipType := accesscontrol.OwnershipSecondary
	if input.OwnershipType != "" {
		ownershipType = accesscontrol.OwnershipType(input.OwnershipType)
	}
	if err := rule.SetOwnershipType(ownershipType); err != nil {
		return nil, err
	}

	// Set type-specific fields
	switch ruleType {
	case accesscontrol.ScopeRuleTagMatch:
		if len(input.MatchTags) == 0 {
			return nil, fmt.Errorf("%w: match_tags required for tag_match rules", shared.ErrValidation)
		}
		logic := accesscontrol.MatchLogicAny
		if input.MatchLogic == "all" {
			logic = accesscontrol.MatchLogicAll
		}
		if err := rule.SetMatchTags(input.MatchTags, logic); err != nil {
			return nil, err
		}

	case accesscontrol.ScopeRuleAssetGroupMatch:
		if len(input.MatchAssetGroupIDs) == 0 {
			return nil, fmt.Errorf("%w: match_asset_group_ids required for asset_group_match rules", shared.ErrValidation)
		}
		ids := make([]shared.ID, 0, len(input.MatchAssetGroupIDs))
		for _, idStr := range input.MatchAssetGroupIDs {
			id, err := shared.IDFromString(idStr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid asset group id: %s", shared.ErrValidation, idStr)
			}
			ids = append(ids, id)
		}
		// Security: Validate all asset groups belong to the same tenant
		if err := s.validateAssetGroupOwnership(ctx, tenantID, ids); err != nil {
			return nil, err
		}
		if err := rule.SetMatchAssetGroupIDs(ids); err != nil {
			return nil, err
		}
	}

	if err := s.acRepo.CreateScopeRule(ctx, rule); err != nil {
		return nil, fmt.Errorf("failed to create scope rule: %w", err)
	}

	// Run initial reconciliation for this rule
	rr, err := s.reconcileRule(ctx, rule)
	if err != nil {
		s.logger.Warn("initial reconciliation failed", "rule_id", rule.ID().String(), "error", logger.SanitizeError(err))
	} else {
		s.logger.Info("scope rule created and reconciled",
			"rule_id", rule.ID().String(),
			"name", logger.SanitizeValue(rule.Name()),
			"assets_added", rr.added,
		)
	}
	s.refreshAccessIncremental(ctx, rule.TenantID(), rule.GroupID(), rule.OwnershipType(), rr.newlyAddedIDs)

	return rule, nil
}

// GetRule retrieves a scope rule by ID with tenant isolation.
func (s *RuleService) GetRule(ctx context.Context, tenantID, ruleID string) (*accesscontrol.ScopeRule, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid rule id", shared.ErrValidation)
	}
	return s.acRepo.GetScopeRule(ctx, tid, id)
}

// UpdateRuleInput represents the input for updating a scope rule.
type UpdateRuleInput struct {
	Name               *string  `json:"name" validate:"omitempty,min=2,max=200"`
	Description        *string  `json:"description" validate:"omitempty,max=1000"`
	MatchTags          []string `json:"match_tags"`
	MatchLogic         *string  `json:"match_logic" validate:"omitempty,oneof=any all"`
	MatchAssetGroupIDs []string `json:"match_asset_group_ids"`
	OwnershipType      *string  `json:"ownership_type" validate:"omitempty,oneof=primary secondary stakeholder informed"`
	Priority           *int     `json:"priority"`
	IsActive           *bool    `json:"is_active"`
}

// UpdateRule updates an existing scope rule.
// With ErrRulesUnfinished the rule is returned too: it was saved, but not all of the
// team's rules were applied.
func (s *RuleService) UpdateRule(ctx context.Context, tenantID, ruleID string, input UpdateRuleInput) (*accesscontrol.ScopeRule, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	defer s.tagRulesChanged(tid)
	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid rule id", shared.ErrValidation)
	}

	if err := s.checkRuleDelegation(ctx, tid); err != nil {
		return nil, err
	}

	rule, err := s.acRepo.GetScopeRule(ctx, tid, id)
	if err != nil {
		return nil, err
	}

	// Track if matching criteria changed (to decide if re-reconciliation needed)
	matchingChanged := false

	if input.Name != nil {
		if err := rule.UpdateName(*input.Name); err != nil {
			return nil, err
		}
	}
	if input.Description != nil {
		rule.UpdateDescription(*input.Description)
	}
	if input.Priority != nil {
		rule.SetPriority(*input.Priority)
	}
	if input.IsActive != nil {
		if *input.IsActive {
			rule.Activate()
		} else {
			rule.Deactivate()
		}
		matchingChanged = true // Activation state affects matching
	}
	if input.OwnershipType != nil {
		if err := rule.SetOwnershipType(accesscontrol.OwnershipType(*input.OwnershipType)); err != nil {
			return nil, err
		}
	}

	if input.MatchTags != nil && rule.RuleType() == accesscontrol.ScopeRuleTagMatch {
		logic := rule.MatchLogic()
		if input.MatchLogic != nil {
			logic = accesscontrol.MatchLogic(*input.MatchLogic)
		}
		if err := rule.SetMatchTags(input.MatchTags, logic); err != nil {
			return nil, err
		}
		matchingChanged = true
	} else if input.MatchLogic != nil && rule.RuleType() == accesscontrol.ScopeRuleTagMatch {
		if err := rule.SetMatchTags(rule.MatchTags(), accesscontrol.MatchLogic(*input.MatchLogic)); err != nil {
			return nil, err
		}
		matchingChanged = true
	}

	if input.MatchAssetGroupIDs != nil && rule.RuleType() == accesscontrol.ScopeRuleAssetGroupMatch {
		ids := make([]shared.ID, 0, len(input.MatchAssetGroupIDs))
		for _, idStr := range input.MatchAssetGroupIDs {
			agID, err := shared.IDFromString(idStr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid asset group id: %s", shared.ErrValidation, idStr)
			}
			ids = append(ids, agID)
		}
		// Security: Validate all asset groups belong to the same tenant
		if err := s.validateAssetGroupOwnership(ctx, tid, ids); err != nil {
			return nil, err
		}
		if err := rule.SetMatchAssetGroupIDs(ids); err != nil {
			return nil, err
		}
		matchingChanged = true
	}

	if err := s.acRepo.UpdateScopeRule(ctx, tid, rule); err != nil {
		return nil, fmt.Errorf("failed to update scope rule: %w", err)
	}

	// When the matching criteria or the activation changed, reconcile the
	// whole group: it adds the new matches AND removes the auto-assignments no
	// active rule matches any more (a narrowed or deactivated rule used to
	// keep everything it had granted, research 21b M-2). A deactivation also
	// drops the rule's rows in the database (migration 001051). A narrowed rule
	// takes assets away from the team on purpose, so a failure is not a success:
	// the rule is saved, and saving it again tries again.
	if matchingChanged {
		rr, err := s.ReconcileGroup(ctx, tid.String(), rule.GroupID().String())
		if err != nil {
			if !errors.Is(err, ErrRulesUnfinished) {
				err = fmt.Errorf("%w: %w", ErrRulesUnfinished, err)
			}
			return rule, err
		}
		s.logger.Info("scope rule updated and reconciled", "rule_id", rule.ID().String(),
			"assets_added", rr.AssetsAdded, "assets_removed", rr.AssetsRemoved)
	}

	return rule, nil
}

// DeleteRule deletes a scope rule and removes its auto-assignments atomically.
func (s *RuleService) DeleteRule(ctx context.Context, tenantID, ruleID string) error {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	defer s.tagRulesChanged(tid)
	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return fmt.Errorf("%w: invalid rule id", shared.ErrValidation)
	}

	// Fetch rule first for logging (and to verify it exists)
	rule, err := s.acRepo.GetScopeRule(ctx, tid, id)
	if err != nil {
		return err
	}

	// The rule's auto-assigned assets leave its team: a caller restricted to
	// their scope rows may delete only a rule of a team whose assets (and the
	// rule's own) are all in their own scope; otherwise they could strip
	// another unit's team.
	if s.delegation != nil {
		held, lerr := s.acRepo.ListAssetIDsByScopeRule(ctx, tid, id)
		if lerr != nil {
			return fmt.Errorf("failed to list the rule's assets: %w", lerr)
		}
		groupAssets, lerr := s.acRepo.ListAssetsByGroup(ctx, rule.GroupID())
		if lerr != nil {
			return fmt.Errorf("failed to list the team's assets: %w", lerr)
		}
		held = append(held, groupAssets...)
		admit, unrestricted, derr := s.delegation.Delegable(ctx, tid, held)
		if derr != nil {
			return derr
		}
		if !unrestricted {
			for _, a := range held {
				if !admit(a) {
					return ErrRuleNeedsFullScope
				}
			}
		}
	}

	// Atomically remove auto-assigned assets AND delete the rule in one transaction
	removed, err := s.acRepo.DeleteScopeRuleWithCleanup(ctx, tid, id)
	if err != nil {
		return fmt.Errorf("failed to delete scope rule: %w", err)
	}

	// Refresh access for the affected tenant only (one rebuild instead of per-asset)
	if removed > 0 {
		if err := s.acRepo.RefreshUserAccessibleAssetsForTenant(ctx, tid); err != nil {
			s.logger.Warn("failed to refresh access after rule deletion", "error", err)
		}
	}

	s.logger.Info("scope rule deleted", "rule_id", ruleID, "name", rule.Name(), "assets_removed", removed)
	return nil
}

// ListRules lists scope rules for a group with tenant isolation.
func (s *RuleService) ListRules(ctx context.Context, tenantID, groupID string, filter accesscontrol.ScopeRuleFilter) ([]*accesscontrol.ScopeRule, int64, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	gid, err := shared.IDFromString(groupID)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid group id", shared.ErrValidation)
	}
	if filter.Limit <= 0 {
		filter.Limit = 50
	} else if filter.Limit > 100 {
		filter.Limit = 100
	}
	rules, err := s.acRepo.ListScopeRules(ctx, tid, gid, filter)
	if err != nil {
		return nil, 0, err
	}
	count, err := s.acRepo.CountScopeRules(ctx, tid, gid, filter)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count scope rules: %w", err)
	}
	return rules, count, nil
}

// PreviewScopeRuleResult shows what assets would be affected by a rule.
type PreviewScopeRuleResult struct {
	RuleID          string `json:"rule_id"`
	RuleName        string `json:"rule_name"`
	MatchingAssets  int    `json:"matching_assets"`
	AlreadyAssigned int    `json:"already_assigned"`
	WouldAdd        int    `json:"would_add"`
}

// PreviewScopeRule shows what assets would match a rule without applying changes.
func (s *RuleService) PreviewScopeRule(ctx context.Context, tenantID, ruleID string) (*PreviewScopeRuleResult, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid rule id", shared.ErrValidation)
	}

	rule, err := s.acRepo.GetScopeRule(ctx, tid, id)
	if err != nil {
		return nil, err
	}

	matchingAssetIDs, err := s.findMatchingAssets(ctx, rule)
	if err != nil {
		return nil, fmt.Errorf("failed to find matching assets: %w", err)
	}

	// Check which are already assigned
	existingAssetIDs, err := s.acRepo.ListAssetsByGroup(ctx, rule.GroupID())
	if err != nil {
		return nil, fmt.Errorf("failed to list existing assets: %w", err)
	}
	existingSet := make(map[shared.ID]struct{}, len(existingAssetIDs))
	for _, id := range existingAssetIDs {
		existingSet[id] = struct{}{}
	}

	alreadyAssigned := 0
	for _, assetID := range matchingAssetIDs {
		if _, exists := existingSet[assetID]; exists {
			alreadyAssigned++
		}
	}

	return &PreviewScopeRuleResult{
		RuleID:          rule.ID().String(),
		RuleName:        rule.Name(),
		MatchingAssets:  len(matchingAssetIDs),
		AlreadyAssigned: alreadyAssigned,
		WouldAdd:        len(matchingAssetIDs) - alreadyAssigned,
	}, nil
}

// ReconcileGroupResult shows the result of a reconciliation run.
type ReconcileGroupResult struct {
	RulesEvaluated int `json:"rules_evaluated"`
	AssetsAdded    int `json:"assets_added"`
	AssetsRemoved  int `json:"assets_removed"`
}

// ErrRulesUnfinished: not every rule of a team was applied, so the team may still have
// assets that no rule gives any more. Whoever asked must hear it; the periodic pass
// tries again.
var ErrRulesUnfinished = errors.New("not all rules of the team were applied")

// ReconcileGroup re-evaluates all active scope rules for a group.
// It adds newly matching assets AND removes stale auto-assigned assets that no longer match.
// When a rule failed, nothing is removed: the assets it gives are not known. Then, and
// when a removal failed, the result comes with ErrRulesUnfinished.
func (s *RuleService) ReconcileGroup(ctx context.Context, tenantID, groupID string) (*ReconcileGroupResult, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	gid, err := shared.IDFromString(groupID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid group id", shared.ErrValidation)
	}

	rules, err := s.acRepo.ListActiveScopeRulesByGroup(ctx, tid, gid)
	if err != nil {
		return nil, fmt.Errorf("failed to list active scope rules: %w", err)
	}

	result := &ReconcileGroupResult{RulesEvaluated: len(rules)}

	// Fetch existing assets for this group ONCE (avoid N+1 in the loop)
	existingAssetIDs, err := s.acRepo.ListAssetsByGroup(ctx, gid)
	if err != nil {
		return nil, fmt.Errorf("failed to list existing assets: %w", err)
	}
	existingSet := make(map[shared.ID]struct{}, len(existingAssetIDs))
	for _, id := range existingAssetIDs {
		existingSet[id] = struct{}{}
	}

	// Collect all assets that should be assigned across all rules
	allMatchedAssets := make(map[shared.ID]struct{})
	var allNewlyAdded []shared.ID
	var lastOwnershipType accesscontrol.OwnershipType
	var failed error
	for _, rule := range rules {
		rr, err := s.reconcileRuleWithExistingSet(ctx, rule, existingSet)
		if err != nil {
			failed = errors.Join(failed, s.ruleFailure("rule", "team rule failed, the team keeps its assets", err,
				"tenant_id", tenantID, "group_id", groupID, "rule_id", rule.ID().String()))
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w: %w", ErrRulesUnfinished, failed)
			}
			continue
		}
		result.AssetsAdded += rr.added
		allNewlyAdded = append(allNewlyAdded, rr.newlyAddedIDs...)
		lastOwnershipType = rule.OwnershipType()
		for _, id := range rr.matchingAssets {
			allMatchedAssets[id] = struct{}{}
		}
	}

	var staleIDs []shared.ID
	if failed == nil {
		staleIDs, result.AssetsRemoved, failed = s.removeUnmatched(ctx, tid, gid, allMatchedAssets)
	}

	// Incremental refresh for added and removed assets
	s.refreshAccessIncremental(ctx, tid, gid, lastOwnershipType, allNewlyAdded)
	s.refreshAccessForRemovedAssets(ctx, tid, gid, staleIDs)

	s.logger.Info("group reconciliation complete",
		"group_id", groupID,
		"rules_evaluated", result.RulesEvaluated,
		"finished", failed == nil,
		"assets_added", result.AssetsAdded,
	)

	// Broadcast membership changes via WebSocket
	if s.broadcaster != nil && (result.AssetsAdded > 0 || result.AssetsRemoved > 0) {
		s.broadcastGroupChange(tid, gid, "scope_rule_reconciled", result.AssetsAdded, result.AssetsRemoved)
	}
	if failed != nil {
		return result, fmt.Errorf("%w: %w", ErrRulesUnfinished, failed)
	}

	return result, nil
}

// removeUnmatched removes the assets the team got from its rules and that are
// not in matched. It returns the ids whose access must be refreshed.
func (s *RuleService) removeUnmatched(ctx context.Context, tenantID, groupID shared.ID, matched map[shared.ID]struct{}) ([]shared.ID, int, error) {
	current, err := s.acRepo.ListAutoAssignedAssets(ctx, tenantID, groupID)
	if err != nil {
		return nil, 0, s.ruleFailure("current", "team's assets not read, none removed", err,
			"tenant_id", tenantID.String(), "group_id", groupID.String())
	}
	var stale []shared.ID
	for _, assetID := range current {
		if _, ok := matched[assetID]; !ok {
			stale = append(stale, assetID)
		}
	}
	if len(stale) == 0 {
		return nil, 0, nil
	}
	removed, err := s.acRepo.BulkDeleteAutoAssignedForAssets(ctx, stale, groupID)
	if err != nil {
		err = s.ruleFailure("remove", "assets no rule gives any more not removed", err,
			"tenant_id", tenantID.String(), "group_id", groupID.String(), "removed", removed, "assets", len(stale))
		// The refresh of one asset assumes the team no longer has it. Which
		// of these it still has is not known, so recompute from what is stored.
		if removed > 0 {
			if rerr := s.acRepo.RefreshUserAccessibleAssetsForTenant(ctx, tenantID); rerr != nil {
				s.logger.Error("failed to refresh user accessible assets (full)", "error", rerr)
			}
		}
		return nil, removed, err
	}
	return stale, removed, nil
}

// EvaluateAsset evaluates all active scope rules in a tenant against a single asset.
// Called when an asset is created or its tags change.
// It both adds new matches and removes stale auto-assignments for groups that no longer match.
// assetGroupIDs nil means the caller does not know them: they are read here. When they
// cannot be read, the teams with an asset group rule keep the asset.
func (s *RuleService) EvaluateAsset(ctx context.Context, tenantID shared.ID, assetID shared.ID, tags []string, assetGroupIDs []shared.ID) error {
	rules, err := s.acRepo.ListActiveScopeRulesByTenant(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("failed to list active scope rules: %w", err)
	}

	// Get current auto-assigned groups for this asset (needed for stale cleanup)
	currentAutoGroups, err := s.acRepo.ListAutoAssignedGroupsForAsset(ctx, assetID)
	if err != nil {
		return fmt.Errorf("failed to list current auto-assigned groups: %w", err)
	}

	if len(rules) == 0 && len(currentAutoGroups) == 0 {
		return nil
	}

	// The teams whose rules could not all be checked keep the asset.
	unchecked := make(map[shared.ID]struct{})
	assetGroupIDs, failed := s.assetGroupsForRules(ctx, tenantID, assetID, assetGroupIDs, rules, unchecked)

	// Collect all matched assignments, then batch insert + single refresh
	type matchedAssignment struct {
		ao   *accesscontrol.AssetOwner
		rule *accesscontrol.ScopeRule
	}
	var matched []matchedAssignment

	for _, rule := range rules {
		isMatch := false

		switch rule.RuleType() {
		case accesscontrol.ScopeRuleTagMatch:
			isMatch = matchTags(tags, rule.MatchTags(), rule.MatchLogic())
		case accesscontrol.ScopeRuleAssetGroupMatch:
			isMatch = matchAssetGroups(assetGroupIDs, rule.MatchAssetGroupIDs())
		}

		if isMatch {
			ao, err := accesscontrol.NewAssetOwnerForGroup(assetID, rule.GroupID(), rule.OwnershipType(), nil)
			if err != nil {
				failed = errors.Join(failed, s.ruleFailure("rule", "team rule failed, the team keeps its assets", err,
					"tenant_id", tenantID.String(), "group_id", rule.GroupID().String(), "rule_id", rule.ID().String()))
				unchecked[rule.GroupID()] = struct{}{}
				continue
			}
			matched = append(matched, matchedAssignment{ao: ao, rule: rule})
		}
	}

	// Collect matched group IDs for stale comparison
	matchedGroupIDs := make(map[shared.ID]struct{})
	groupOwnership := make(map[shared.ID]accesscontrol.OwnershipType)
	for _, m := range matched {
		gid := m.rule.GroupID()
		matchedGroupIDs[gid] = struct{}{}
		existing, ok := groupOwnership[gid]
		if !ok || ownershipPriority(m.rule.OwnershipType()) > ownershipPriority(existing) {
			groupOwnership[gid] = m.rule.OwnershipType()
		}
	}

	// Remove stale auto-assignments: groups the asset was assigned to but no longer matches
	staleGroupIDs, err := s.takeAssetFromTeams(ctx, tenantID, assetID, slices.DeleteFunc(slices.Clone(currentAutoGroups), func(gid shared.ID) bool {
		_, stillMatched := matchedGroupIDs[gid]
		_, keep := unchecked[gid]
		return stillMatched || keep
	}))
	failed = errors.Join(failed, err)

	if len(matched) == 0 {
		return failed
	}

	// Group by rule for source tracking - each rule needs its own bulk insert
	ruleOwners := make(map[shared.ID][]*accesscontrol.AssetOwner)
	for _, m := range matched {
		ruleOwners[m.rule.ID()] = append(ruleOwners[m.rule.ID()], m.ao)
	}

	totalAdded := 0
	for rID, aos := range ruleOwners {
		rid := rID
		added, err := s.acRepo.BulkCreateAssetOwnersWithSource(ctx, aos, "scope_rule", &rid)
		if err != nil {
			s.logger.Warn("failed to bulk auto-assign asset", "rule_id", rid.String(), "error", err)
			continue
		}
		totalAdded += added
	}

	// Use incremental refresh for single-asset evaluation (not full materialized view refresh)
	if totalAdded > 0 {
		for gid, ot := range groupOwnership {
			if err := s.acRepo.RefreshAccessForAssetAssign(ctx, gid, assetID, string(ot)); err != nil {
				s.logger.Warn("failed to refresh access for asset assign", "error", err)
			}
		}
	}

	// Broadcast membership changes to subscribed WebSocket clients
	if s.broadcaster != nil && (totalAdded > 0 || len(staleGroupIDs) > 0) {
		for gid := range matchedGroupIDs {
			s.broadcastGroupChange(tenantID, gid, "scope_rule_evaluated", totalAdded, len(staleGroupIDs))
		}
		for _, gid := range staleGroupIDs {
			s.broadcastGroupChange(tenantID, gid, "scope_rule_evaluated", totalAdded, len(staleGroupIDs))
		}
	}

	return failed
}

// takeAssetFromTeams removes an asset that the rules of these teams no longer give, and
// its access. It returns the teams that lost it. Only a removal that happened is
// refreshed: the refresh takes the access of the team's members away.
func (s *RuleService) takeAssetFromTeams(ctx context.Context, tenantID, assetID shared.ID, teams []shared.ID) ([]shared.ID, error) {
	var failed error
	removed := make([]shared.ID, 0, len(teams))
	for _, gid := range teams {
		if err := s.acRepo.DeleteAutoAssignedForAsset(ctx, assetID, gid); err != nil {
			failed = errors.Join(failed, s.ruleFailure("remove", "assets no rule gives any more not removed", err,
				"tenant_id", tenantID.String(), "group_id", gid.String(), "asset_id", assetID.String()))
			continue
		}
		removed = append(removed, gid)
	}
	if len(removed) > incrementalRefreshThreshold {
		if err := s.acRepo.RefreshUserAccessibleAssetsForTenant(ctx, tenantID); err != nil {
			s.logger.Warn("failed to refresh access after stale cleanup (full)", "error", err)
		}
		return removed, failed
	}
	for _, gid := range removed {
		if err := s.acRepo.RefreshAccessForAssetUnassign(ctx, gid, assetID); err != nil {
			s.logger.Warn("failed to refresh access for stale unassign", "error", err)
		}
	}
	return removed, failed
}

// assetGroupsForRules reads the asset groups of an asset when a rule needs them and
// the caller does not know them (known nil). When that fails, the teams of those rules
// are put in unchecked.
func (s *RuleService) assetGroupsForRules(ctx context.Context, tenantID, assetID shared.ID, known []shared.ID,
	rules []*accesscontrol.ScopeRule, unchecked map[shared.ID]struct{}) ([]shared.ID, error) {
	if known != nil || !slices.ContainsFunc(rules, isAssetGroupRule) {
		return known, nil
	}
	ids, err := s.assetGroupsOf(ctx, tenantID, assetID)
	if err == nil {
		return ids, nil
	}
	for _, rule := range rules {
		if isAssetGroupRule(rule) {
			unchecked[rule.GroupID()] = struct{}{}
		}
	}
	return nil, s.ruleFailure("asset_groups", "asset groups of an asset not read, its teams keep it", err,
		"tenant_id", tenantID.String(), "asset_id", assetID.String())
}

func isAssetGroupRule(rule *accesscontrol.ScopeRule) bool {
	return rule.RuleType() == accesscontrol.ScopeRuleAssetGroupMatch
}

func (s *RuleService) assetGroupsOf(ctx context.Context, tenantID, assetID shared.ID) ([]shared.ID, error) {
	if s.agReader == nil {
		return nil, errNoAssetGroupReader
	}
	return s.agReader.ListAssetGroupIDsOfAsset(ctx, tenantID, assetID)
}

// reconcileResult holds the results of a rule reconciliation.
type reconcileResult struct {
	added          int
	matchingAssets []shared.ID
	newlyAddedIDs  []shared.ID
}

// reconcileRule applies a single rule to find and assign matching assets.
// Uses batch insert + single refresh instead of per-asset queries.
func (s *RuleService) reconcileRule(ctx context.Context, rule *accesscontrol.ScopeRule) (reconcileResult, error) {
	result, err := s.reconcileRuleWithMatches(ctx, rule)
	return result, err
}

// reconcileRuleWithMatches applies a single rule and returns the reconcile result
// including newly added asset IDs (for incremental refresh).
func (s *RuleService) reconcileRuleWithMatches(ctx context.Context, rule *accesscontrol.ScopeRule) (reconcileResult, error) {
	existingAssetIDs, err := s.acRepo.ListAssetsByGroup(ctx, rule.GroupID())
	if err != nil {
		return reconcileResult{}, fmt.Errorf("failed to list existing assets: %w", err)
	}
	existingSet := make(map[shared.ID]struct{}, len(existingAssetIDs))
	for _, id := range existingAssetIDs {
		existingSet[id] = struct{}{}
	}
	return s.reconcileRuleWithExistingSet(ctx, rule, existingSet)
}

// reconcileRuleWithExistingSet applies a single rule using a pre-fetched existing asset set.
// This avoids N+1 queries when called from ReconcileGroup.
func (s *RuleService) reconcileRuleWithExistingSet(ctx context.Context, rule *accesscontrol.ScopeRule, existingSet map[shared.ID]struct{}) (reconcileResult, error) {
	matchingAssetIDs, err := s.findMatchingAssets(ctx, rule)
	if err != nil {
		return reconcileResult{}, err
	}

	if len(matchingAssetIDs) == 0 {
		return reconcileResult{}, nil
	}

	// Collect new assets to assign
	owners := make([]*accesscontrol.AssetOwner, 0, len(matchingAssetIDs))
	newIDs := make([]shared.ID, 0, len(matchingAssetIDs))
	for _, assetID := range matchingAssetIDs {
		if _, exists := existingSet[assetID]; exists {
			continue // Already assigned
		}
		ao, err := accesscontrol.NewAssetOwnerForGroup(assetID, rule.GroupID(), rule.OwnershipType(), nil)
		if err != nil {
			continue
		}
		owners = append(owners, ao)
		newIDs = append(newIDs, assetID)
	}

	if len(owners) == 0 {
		return reconcileResult{matchingAssets: matchingAssetIDs}, nil
	}

	// Batch insert all new assignments (1 query instead of N)
	ruleID := rule.ID()
	added, err := s.acRepo.BulkCreateAssetOwnersWithSource(ctx, owners, "scope_rule", &ruleID)
	if err != nil {
		return reconcileResult{}, fmt.Errorf("failed to bulk assign assets: %w", err)
	}

	// Trim newIDs to only the count actually inserted (some may have been skipped as duplicates)
	if added < len(newIDs) {
		newIDs = newIDs[:added]
	}

	return reconcileResult{
		added:          added,
		matchingAssets: matchingAssetIDs,
		newlyAddedIDs:  newIDs,
	}, nil
}

// incrementalRefreshThreshold is the maximum number of assets for which we use
// per-asset incremental refresh instead of a full materialized view refresh.
const incrementalRefreshThreshold = 100

// refreshAccessIncremental refreshes access using per-asset incremental stored procedures
// when the number of affected assets is small, falling back to a full refresh for large batches.
func (s *RuleService) refreshAccessIncremental(ctx context.Context, tenantID, groupID shared.ID, ownershipType accesscontrol.OwnershipType, assetIDs []shared.ID) {
	if len(assetIDs) == 0 {
		return
	}

	if len(assetIDs) > incrementalRefreshThreshold {
		if err := s.acRepo.RefreshUserAccessibleAssetsForTenant(ctx, tenantID); err != nil {
			s.logger.Warn("failed to refresh user accessible assets (full)", "error", err)
		}
		return
	}

	for _, assetID := range assetIDs {
		if err := s.acRepo.RefreshAccessForAssetAssign(ctx, groupID, assetID, string(ownershipType)); err != nil {
			s.logger.Warn("failed to incremental refresh for asset assign",
				"group_id", groupID.String(), "asset_id", assetID.String(), "error", err)
		}
	}
}

// refreshAccessForRemovedAssets refreshes access after assets are unassigned from a group.
func (s *RuleService) refreshAccessForRemovedAssets(ctx context.Context, tenantID, groupID shared.ID, assetIDs []shared.ID) {
	if len(assetIDs) == 0 {
		return
	}

	if len(assetIDs) > incrementalRefreshThreshold {
		if err := s.acRepo.RefreshUserAccessibleAssetsForTenant(ctx, tenantID); err != nil {
			s.logger.Warn("failed to refresh user accessible assets (full)", "error", err)
		}
		return
	}

	for _, assetID := range assetIDs {
		if err := s.acRepo.RefreshAccessForAssetUnassign(ctx, groupID, assetID); err != nil {
			s.logger.Warn("failed to incremental refresh for asset unassign",
				"group_id", groupID.String(), "asset_id", assetID.String(), "error", err)
		}
	}
}

// maxReconcileAssets is the safety cap for matching assets per rule.
// If exceeded, the rule is too broad and should be refined.
const maxReconcileAssets = 50000

// findMatchingAssets returns asset IDs that match a rule's criteria.
func (s *RuleService) findMatchingAssets(ctx context.Context, rule *accesscontrol.ScopeRule) ([]shared.ID, error) {
	var ids []shared.ID
	var err error
	switch rule.RuleType() {
	case accesscontrol.ScopeRuleTagMatch:
		ids, err = s.acRepo.FindAssetsByTagMatch(ctx, rule.TenantID(), rule.MatchTags(), rule.MatchLogic())
	case accesscontrol.ScopeRuleAssetGroupMatch:
		ids, err = s.acRepo.FindAssetsByAssetGroupMatch(ctx, rule.TenantID(), rule.MatchAssetGroupIDs())
	default:
		return nil, fmt.Errorf("%w: unknown rule type: %s", shared.ErrValidation, rule.RuleType())
	}
	if err != nil {
		return nil, err
	}
	if len(ids) > maxReconcileAssets {
		s.logger.Warn("scope rule matches too many assets, truncating",
			"rule_id", rule.ID().String(), "matched", len(ids), "limit", maxReconcileAssets)
		ids = ids[:maxReconcileAssets]
	}
	return ids, nil
}

// matchTags checks if asset tags match rule tags based on logic.
func matchTags(assetTags, ruleTags []string, logic accesscontrol.MatchLogic) bool {
	if len(ruleTags) == 0 {
		return false
	}
	tagSet := make(map[string]struct{}, len(assetTags))
	for _, t := range assetTags {
		tagSet[t] = struct{}{}
	}

	if logic == accesscontrol.MatchLogicAll {
		for _, t := range ruleTags {
			if _, ok := tagSet[t]; !ok {
				return false
			}
		}
		return true
	}

	// MatchLogicAny
	for _, t := range ruleTags {
		if _, ok := tagSet[t]; ok {
			return true
		}
	}
	return false
}

// ownershipPriority returns the priority rank of an ownership type (higher = more access).
func ownershipPriority(ot accesscontrol.OwnershipType) int {
	switch ot {
	case accesscontrol.OwnershipPrimary:
		return 4
	case accesscontrol.OwnershipSecondary:
		return 3
	case accesscontrol.OwnershipStakeholder:
		return 2
	case accesscontrol.OwnershipInformed:
		return 1
	default:
		return 0
	}
}

// matchAssetGroups checks if asset belongs to any of the rule's asset groups.
func matchAssetGroups(assetGroupIDs, ruleGroupIDs []shared.ID) bool {
	set := make(map[shared.ID]struct{}, len(assetGroupIDs))
	for _, id := range assetGroupIDs {
		set[id] = struct{}{}
	}
	for _, id := range ruleGroupIDs {
		if _, ok := set[id]; ok {
			return true
		}
	}
	return false
}

// validateAssetGroupOwnership verifies all asset group IDs belong to the specified tenant.
// This prevents cross-tenant data access via scope rules.
func (s *RuleService) validateAssetGroupOwnership(ctx context.Context, tenantID shared.ID, assetGroupIDs []shared.ID) error {
	if s.agValidator == nil {
		// If validator not wired, skip validation (backward compat)
		s.logger.Warn("asset group validator not set, skipping cross-tenant validation")
		return nil
	}
	return s.agValidator.ValidateAssetGroupsBelongToTenant(ctx, tenantID, assetGroupIDs)
}

// ReconcileByAssetGroup finds the access groups of tenantID that have scope
// rules referencing the given asset group, and reconciles each one (adds new
// matches, removes stale auto-assignments). Called when asset group
// membership changes (assets added/removed). It used to look the rules up
// with a zero tenant id, which matched nothing, so asset-group changes waited
// for the 30-minute reconcile (research 21b M-3).
func (s *RuleService) ReconcileByAssetGroup(ctx context.Context, tenantID, assetGroupID shared.ID) {
	if tenantID.IsZero() {
		return
	}
	groupIDs, err := s.acRepo.ListGroupsWithAssetGroupMatchRule(ctx, tenantID, assetGroupID)
	if err != nil {
		s.logger.Warn("failed to find groups referencing asset group",
			"asset_group_id", assetGroupID.String(), "error", err)
		return
	}

	if len(groupIDs) == 0 {
		return // No scope rules reference this asset group
	}

	for _, gid := range groupIDs {
		if _, err := s.ReconcileGroup(ctx, tenantID.String(), gid.String()); err != nil {
			s.logger.Warn("failed to reconcile group after asset group change",
				"group_id", gid.String(), "asset_group_id", assetGroupID.String(), "error", err)
		}
	}
}

// ReconcileGroupByIDs reconciles a group using parsed IDs (for use by background controller).
// A pass that did not finish is an error: what could be added was, the next pass does the rest.
func (s *RuleService) ReconcileGroupByIDs(ctx context.Context, tenantID, groupID shared.ID) error {
	_, err := s.ReconcileGroup(ctx, tenantID.String(), groupID.String())
	return err
}

// scopeChangeEvent is the WebSocket payload for scope rule membership changes.
type scopeChangeEvent struct {
	EventType     string `json:"event_type"`
	GroupID       string `json:"group_id"`
	AssetsAdded   int    `json:"assets_added"`
	AssetsRemoved int    `json:"assets_removed"`
}

// broadcastGroupChange sends a scope rule change event to WebSocket subscribers.
func (s *RuleService) broadcastGroupChange(tenantID, groupID shared.ID, eventType string, added, removed int) {
	channel := "group:" + groupID.String()
	event := scopeChangeEvent{
		EventType:     eventType,
		GroupID:       groupID.String(),
		AssetsAdded:   added,
		AssetsRemoved: removed,
	}
	s.broadcaster.BroadcastScopeChange(channel, event, tenantID.String())
}

// TagRulesInvalidator is told when a rule that decides which asset tags are
// governing was saved, so the governing-tag set is not stale (taggov).
type TagRulesInvalidator interface{ Invalidate(tenantID shared.ID) }

// SetTagRulesInvalidator wires it.
func (s *RuleService) SetTagRulesInvalidator(i TagRulesInvalidator) { s.tagRules = i }

func (s *RuleService) tagRulesChanged(tenantID shared.ID) {
	if s.tagRules != nil {
		s.tagRules.Invalidate(tenantID)
	}
}
