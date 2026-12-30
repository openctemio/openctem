package assignment

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/group"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// validFindingPriorities are the allowed values for SetFindingPriority option.
var validFindingPriorities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true, "informational": true,
}

const (
	maxConditionArraySize = 50
	maxConditionValueLen  = 200
)

// validateAssignmentConditions validates the conditions at rule creation/update time.
func validateAssignmentConditions(conds accesscontrol.AssignmentConditions) error {
	type condArray struct {
		name   string
		values []string
	}
	arrays := []condArray{
		{"finding_severity", conds.FindingSeverity},
		{"finding_source", conds.FindingSource},
		{"finding_type", conds.FindingType},
		{"asset_tags", conds.AssetTags},
		{"asset_type", conds.AssetTypes},
	}
	for _, a := range arrays {
		if len(a.values) > maxConditionArraySize {
			return fmt.Errorf("%w: %s exceeds maximum of %d entries", shared.ErrValidation, a.name, maxConditionArraySize)
		}
		for _, v := range a.values {
			if len(v) > maxConditionValueLen {
				return fmt.Errorf("%w: %s value exceeds maximum length of %d characters", shared.ErrValidation, a.name, maxConditionValueLen)
			}
			if len(strings.TrimSpace(v)) == 0 {
				return fmt.Errorf("%w: %s contains empty value", shared.ErrValidation, a.name)
			}
		}
	}

	if conds.FilePathPattern != "" && len(conds.FilePathPattern) > 500 {
		return fmt.Errorf("%w: file_path_pattern exceeds maximum length of 500 characters", shared.ErrValidation)
	}

	return nil
}

// validateAssignmentOptions validates the assignment options at rule creation time.
func validateAssignmentOptions(opts accesscontrol.AssignmentOptions) error {
	if opts.SetFindingPriority != "" {
		if !validFindingPriorities[strings.ToLower(opts.SetFindingPriority)] {
			return fmt.Errorf("%w: invalid set_finding_priority value: %s (must be critical, high, medium, low, or info)", shared.ErrValidation, opts.SetFindingPriority)
		}
	}
	return nil
}

// RuleService handles assignment rule business operations.
type RuleService struct {
	tagRules   TagRulesInvalidator
	acRepo     accesscontrol.Repository
	groupRepo  group.Repository
	findings   RuleTestFindings
	testLimits testLimits
	testing    sync.Map // who has a rule test running
	dataScope  *datascope.Enforcer
	logger     *logger.Logger
}

// NewRuleService creates a new RuleService.
func NewRuleService(
	acRepo accesscontrol.Repository,
	groupRepo group.Repository,
	log *logger.Logger,
) *RuleService {
	return &RuleService{
		acRepo:     acRepo,
		groupRepo:  groupRepo,
		testLimits: defaultTestLimits,
		logger:     log.With("service", "assignment_rule"),
	}
}

// SetDataScope wires the data-scope enforcer TestRule reads findings
// through.
func (s *RuleService) SetDataScope(e *datascope.Enforcer) { s.dataScope = e }

// SetFindingRepository sets the reader TestRule looks at findings through.
func (s *RuleService) SetFindingRepository(repo RuleTestFindings) {
	s.findings = repo
}

// CreateRuleInput represents the input for creating an assignment rule.
type CreateRuleInput struct {
	TenantID      string                             `json:"-"`
	Name          string                             `json:"name" validate:"required,min=2,max=200"`
	Description   string                             `json:"description" validate:"max=1000"`
	Priority      int                                `json:"priority"`
	Conditions    accesscontrol.AssignmentConditions `json:"conditions"`
	TargetGroupID string                             `json:"target_group_id" validate:"required,uuid"`
	Options       accesscontrol.AssignmentOptions    `json:"options"`
}

// CreateRule creates a new assignment rule.
func (s *RuleService) CreateRule(ctx context.Context, input CreateRuleInput, createdBy string) (*accesscontrol.AssignmentRule, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	defer s.tagRulesChanged(tenantID)

	targetGroupID, err := shared.IDFromString(input.TargetGroupID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid target group id format", shared.ErrValidation)
	}

	// Verify target group exists and belongs to this tenant
	targetGroup, err := s.groupRepo.GetByTenantAndID(ctx, tenantID, targetGroupID)
	if err != nil {
		return nil, fmt.Errorf("%w: target group not found", shared.ErrValidation)
	}
	if targetGroup.TenantID() != tenantID {
		return nil, fmt.Errorf("%w: target group not found", shared.ErrValidation)
	}
	if !targetGroup.IsActive() {
		return nil, accesscontrol.ErrTargetGroupInactive
	}

	var createdByID *shared.ID
	if createdBy != "" {
		id, err := shared.IDFromString(createdBy)
		if err == nil {
			createdByID = &id
		}
	}

	if err := validateAssignmentConditions(input.Conditions); err != nil {
		return nil, err
	}

	rule, err := accesscontrol.NewAssignmentRule(tenantID, input.Name, input.Conditions, targetGroupID, createdByID)
	if err != nil {
		return nil, err
	}

	if input.Description != "" {
		rule.UpdateDescription(input.Description)
	}
	if input.Priority != 0 {
		rule.UpdatePriority(input.Priority)
	}
	if input.Options != (accesscontrol.AssignmentOptions{}) {
		if err := validateAssignmentOptions(input.Options); err != nil {
			return nil, err
		}
		rule.UpdateOptions(input.Options)
	}

	if err := s.acRepo.CreateAssignmentRule(ctx, rule); err != nil {
		return nil, fmt.Errorf("failed to create assignment rule: %w", err)
	}

	s.logger.Info("assignment rule created", "id", rule.ID().String(), "name", rule.Name())
	return rule, nil
}

// GetRule retrieves an assignment rule by ID.
func (s *RuleService) GetRule(ctx context.Context, tenantIDStr, ruleID string) (*accesscontrol.AssignmentRule, error) {
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}

	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid rule id format", shared.ErrValidation)
	}

	return s.acRepo.GetAssignmentRule(ctx, tenantID, id)
}

// UpdateRuleInput represents the input for updating an assignment rule.
type UpdateRuleInput struct {
	Name          *string                             `json:"name" validate:"omitempty,min=2,max=200"`
	Description   *string                             `json:"description" validate:"omitempty,max=1000"`
	Priority      *int                                `json:"priority"`
	IsActive      *bool                               `json:"is_active"`
	Conditions    *accesscontrol.AssignmentConditions `json:"conditions"`
	TargetGroupID *string                             `json:"target_group_id" validate:"omitempty,uuid"`
	Options       *accesscontrol.AssignmentOptions    `json:"options"`
}

// UpdateRule updates an existing assignment rule.
func (s *RuleService) UpdateRule(ctx context.Context, tenantIDStr, ruleID string, input UpdateRuleInput) (*accesscontrol.AssignmentRule, error) {
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	defer s.tagRulesChanged(tenantID)

	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid rule id format", shared.ErrValidation)
	}

	rule, err := s.acRepo.GetAssignmentRule(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}

	if input.Name != nil {
		if err := rule.UpdateName(*input.Name); err != nil {
			return nil, err
		}
	}

	if input.Description != nil {
		rule.UpdateDescription(*input.Description)
	}

	if input.Priority != nil {
		rule.UpdatePriority(*input.Priority)
	}

	if input.IsActive != nil {
		if *input.IsActive {
			rule.Activate()
		} else {
			rule.Deactivate()
		}
	}

	if input.Conditions != nil {
		if err := validateAssignmentConditions(*input.Conditions); err != nil {
			return nil, err
		}
		rule.UpdateConditions(*input.Conditions)
	}

	if input.TargetGroupID != nil {
		targetGroupID, err := shared.IDFromString(*input.TargetGroupID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid target group id format", shared.ErrValidation)
		}
		// Verify target group exists and belongs to this tenant
		targetGroup, err := s.groupRepo.GetByTenantAndID(ctx, tenantID, targetGroupID)
		if err != nil {
			return nil, fmt.Errorf("%w: target group not found", shared.ErrValidation)
		}
		if targetGroup.TenantID() != tenantID {
			return nil, fmt.Errorf("%w: target group not found", shared.ErrValidation)
		}
		if !targetGroup.IsActive() {
			return nil, accesscontrol.ErrTargetGroupInactive
		}
		if err := rule.UpdateTargetGroup(targetGroupID); err != nil {
			return nil, err
		}
	}

	if input.Options != nil {
		if err := validateAssignmentOptions(*input.Options); err != nil {
			return nil, err
		}
		rule.UpdateOptions(*input.Options)
	}

	if err := s.acRepo.UpdateAssignmentRule(ctx, tenantID, rule); err != nil {
		return nil, fmt.Errorf("failed to update assignment rule: %w", err)
	}

	s.logger.Info("assignment rule updated", "id", ruleID)
	return rule, nil
}

// DeleteRule deletes an assignment rule.
func (s *RuleService) DeleteRule(ctx context.Context, tenantIDStr, ruleID string) error {
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	defer s.tagRulesChanged(tenantID)

	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return fmt.Errorf("%w: invalid rule id format", shared.ErrValidation)
	}

	if err := s.acRepo.DeleteAssignmentRule(ctx, tenantID, id); err != nil {
		return err
	}

	s.logger.Info("assignment rule deleted", "id", ruleID)
	return nil
}

// ListRulesInput represents the input for listing assignment rules.
type ListRulesInput struct {
	TenantID      string
	IsActive      *bool
	TargetGroupID *string
	Search        string
	Limit         int
	Offset        int
	OrderBy       string
	OrderDesc     bool
}

// ListRulesOutput represents the output for listing assignment rules.
type ListRulesOutput struct {
	Rules      []*accesscontrol.AssignmentRule
	TotalCount int64
}

// ListRules lists assignment rules with filtering.
func (s *RuleService) ListRules(ctx context.Context, input ListRulesInput) (*ListRulesOutput, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}

	filter := accesscontrol.AssignmentRuleFilter{
		IsActive:  input.IsActive,
		Search:    input.Search,
		Limit:     input.Limit,
		Offset:    input.Offset,
		OrderBy:   input.OrderBy,
		OrderDesc: input.OrderDesc,
	}

	if input.TargetGroupID != nil {
		gid, err := shared.IDFromString(*input.TargetGroupID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid target group id format", shared.ErrValidation)
		}
		filter.TargetGroupID = &gid
	}

	if filter.Limit <= 0 {
		filter.Limit = 50
	} else if filter.Limit > 100 {
		filter.Limit = 100
	}

	rules, err := s.acRepo.ListAssignmentRules(ctx, tenantID, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to list assignment rules: %w", err)
	}

	count, err := s.acRepo.CountAssignmentRules(ctx, tenantID, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to count assignment rules: %w", err)
	}

	return &ListRulesOutput{
		Rules:      rules,
		TotalCount: count,
	}, nil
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
