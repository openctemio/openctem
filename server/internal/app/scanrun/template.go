package scanrun

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// ========== Template Operations ==========

// CreateTemplateInput represents the input for creating a template.
type CreateTemplateInput struct {
	TenantID    string                 `json:"tenant_id" validate:"required,uuid"`
	Name        string                 `json:"name" validate:"required,min=1,max=255"`
	Description string                 `json:"description" validate:"max=1000"`
	Settings    *scanworkflow.Settings `json:"settings"`
	Tags        []string               `json:"tags" validate:"max=10,dive,max=50"`
	CreatedBy   string                 `json:"created_by" validate:"omitempty,uuid"`
}

// CreateTemplate creates a new scan workflow.
func (s *Service) CreateTemplate(ctx context.Context, input CreateTemplateInput) (*scanworkflow.Workflow, error) {
	s.logger.Info("creating scan workflow", "name", sanitizeLogValue(input.Name))

	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	// Validate tags format (only alphanumeric, dash, underscore allowed)
	if s.securityValidator != nil && len(input.Tags) > 0 {
		result := s.securityValidator.ValidateIdentifiers(input.Tags, 50, "tags")
		if !result.Valid {
			s.logger.Warn("tags validation failed", "errors", result.Errors)
			return nil, fmt.Errorf("%w: %s", shared.ErrValidation, result.Errors[0].Message)
		}
	}

	t, err := scanworkflow.NewWorkflow(tenantID, input.Name, input.Description)
	if err != nil {
		return nil, err
	}

	if input.Settings != nil {
		t.Settings = *input.Settings
	}

	if len(input.Tags) > 0 {
		t.Tags = input.Tags
	}

	if input.CreatedBy != "" {
		createdByID, err := shared.IDFromString(input.CreatedBy)
		if err == nil {
			t.SetCreatedBy(createdByID)
		}
	}

	if err := s.templateRepo.Create(ctx, t); err != nil {
		return nil, err
	}

	// Audit log: template created
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID, ActorID: input.CreatedBy},
		NewSuccessEvent(audit.ActionScanWorkflowCreated, audit.ResourceTypeScanWorkflow, t.ID.String()).
			WithResourceName(t.Name).
			WithMessage(fmt.Sprintf("Scan workflow '%s' created", t.Name)))

	return t, nil
}

// CloneSystemTemplateInput represents the input for cloning a system template.
type CloneSystemTemplateInput struct {
	TenantID         string `json:"tenant_id" validate:"required,uuid"`
	SystemTemplateID string `json:"system_template_id" validate:"required,uuid"`
	NewName          string `json:"new_name" validate:"omitempty,min=1,max=255"`
	CreatedBy        string `json:"created_by" validate:"omitempty,uuid"`
}

// CloneSystemTemplate clones a system template for a tenant.
// This is the "copy-on-use" mechanism for system templates.
func (s *Service) CloneSystemTemplate(ctx context.Context, input CloneSystemTemplateInput) (*scanworkflow.Workflow, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	templateID, err := shared.IDFromString(input.SystemTemplateID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid template id", shared.ErrValidation)
	}

	// Get system template with steps
	systemTemplate, err := s.templateRepo.GetWithSteps(ctx, templateID)
	if err != nil {
		return nil, err
	}

	// Verify it's a system template
	if !systemTemplate.IsSystemTemplate {
		return nil, fmt.Errorf("%w: template is not a system template", shared.ErrValidation)
	}
	if err := scanworkflow.RetiredUseError(systemTemplate); err != nil {
		return nil, err
	}

	// Determine new name
	newName := input.NewName
	if newName == "" {
		newName = systemTemplate.Name + " (Copy)"
	}

	// Clone the template for tenant
	clone := systemTemplate.Clone(newName)
	clone.TenantID = tenantID

	// Set created by
	if input.CreatedBy != "" {
		createdByID, err := shared.IDFromString(input.CreatedBy)
		if err == nil {
			clone.SetCreatedBy(createdByID)
		}
	}

	// Create the cloned template
	if err := s.templateRepo.Create(ctx, clone); err != nil {
		return nil, err
	}

	// Create cloned steps
	if len(clone.Steps) > 0 {
		if err := s.stepRepo.CreateBatch(ctx, clone.Steps); err != nil {
			// Cleanup on failure
			stepsErr := fmt.Errorf("failed to create cloned steps: %w", err)
			if delErr := s.templateRepo.Delete(ctx, clone.ID); delErr != nil {
				stepsErr = errors.Join(stepsErr, fmt.Errorf("remove partial clone: %w", delErr))
			}
			return nil, stepsErr
		}
	}

	s.recordLineage(ctx, tenantID, clone.ID, systemTemplate)

	// Audit log: template cloned
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID, ActorID: input.CreatedBy},
		NewSuccessEvent(audit.ActionScanWorkflowCreated, audit.ResourceTypeScanWorkflow, clone.ID.String()).
			WithResourceName(clone.Name).
			WithMessage(fmt.Sprintf("Scan workflow '%s' cloned from system scan workflow '%s'", clone.Name, systemTemplate.Name)).
			WithMetadata("source_template_id", systemTemplate.ID.String()).
			WithMetadata("source_template_name", systemTemplate.Name))

	return clone, nil
}

// GetTemplate retrieves a template by ID.
// For system templates, this returns the template as read-only (for viewing).
// Use CloneSystemTemplate to create an editable copy for a tenant.
func (s *Service) GetTemplate(ctx context.Context, tenantID, templateID string) (*scanworkflow.Workflow, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	pid, err := shared.IDFromString(templateID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid template id", shared.ErrValidation)
	}

	// First try to get tenant's own template
	t, err := s.templateRepo.GetByTenantAndID(ctx, tid, pid)
	if err == nil {
		return t, nil
	}

	// If not found, check if it's a system template (visible to all tenants)
	if errors.Is(err, shared.ErrNotFound) {
		systemTemplate, sysErr := s.templateRepo.GetSystemTemplateByID(ctx, pid)
		if sysErr == nil {
			// Return system template (read-only)
			return systemTemplate, nil
		}
	}

	return nil, err
}

// GetTemplateWithSteps retrieves a template with its steps for tenantID: one
// of the tenant's own workflows or a system workflow (shared, read-only).
// Another tenant's private workflow is not found: the tenant is part of the
// signature, so a caller cannot read a workflow by its id alone.
func (s *Service) GetTemplateWithSteps(ctx context.Context, tenantID, templateID string) (*scanworkflow.Workflow, error) {
	pid, err := shared.IDFromString(templateID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid template id", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	w, err := s.templateRepo.GetWithSteps(ctx, pid)
	if err != nil {
		return nil, err
	}
	if !w.IsSystemTemplate && w.TenantID != tid {
		s.logger.Warn("SECURITY: cross-tenant scan workflow read attempt",
			"template_id", w.ID.String(),
			"template_tenant_id", w.TenantID.String(),
			"caller_tenant_id", tenantID)
		return nil, shared.ErrNotFound
	}
	return w, nil
}

// ListTemplatesInput represents the input for listing templates.
type ListTemplatesInput struct {
	TenantID string   `json:"tenant_id" validate:"required,uuid"`
	IsActive *bool    `json:"is_active"`
	Tags     []string `json:"tags"`
	Search   string   `json:"search" validate:"max=255"`
	// IncludeRetired also lists retired system workflows.
	IncludeRetired bool `json:"include_retired"`
	Page           int  `json:"page"`
	PerPage        int  `json:"per_page"`
}

// ListTemplates lists templates with filters.
// Returns both tenant-specific templates AND system templates (available to all tenants).
func (s *Service) ListTemplates(ctx context.Context, input ListTemplatesInput) (pagination.Result[*scanworkflow.Workflow], error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return pagination.Result[*scanworkflow.Workflow]{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	filter := scanworkflow.Filter{
		IsActive: input.IsActive,
		Tags:     input.Tags,
		Search:   input.Search,

		IncludeRetired: input.IncludeRetired,
	}

	page := pagination.New(input.Page, input.PerPage)

	// Use ListWithSystemTemplates to include system templates
	return s.templateRepo.ListWithSystemTemplates(ctx, tenantID, filter, page)
}

// UpdateTemplateInput represents the input for updating a template.
type UpdateTemplateInput struct {
	TenantID        string                   `json:"tenant_id" validate:"required,uuid"`
	TemplateID      string                   `json:"template_id" validate:"required,uuid"`
	Name            string                   `json:"name" validate:"omitempty,min=1,max=255"`
	Description     string                   `json:"description" validate:"max=1000"`
	Settings        *scanworkflow.Settings   `json:"settings"`
	Tags            []string                 `json:"tags" validate:"max=10,dive,max=50"`
	IsActive        *bool                    `json:"is_active"`
	UIStartPosition *scanworkflow.UIPosition `json:"ui_start_position"`
	UIEndPosition   *scanworkflow.UIPosition `json:"ui_end_position"`
	// DeltaGating and ContinueOnFailedDependency set the workflow's run
	// rules; nil keeps the stored value (a client that does not know them
	// never turns them off by saving its settings).
	DeltaGating                *bool `json:"delta_gating"`
	ContinueOnFailedDependency *bool `json:"continue_on_failed_dependency"`
	// StageBarrier keeps every chained step behind its predecessors (no
	// stage streaming); nil keeps the stored value.
	StageBarrier *bool `json:"stage_barrier"`
}

// UpdateTemplate updates a template.
// Note: System templates cannot be updated directly. They must be cloned first.
func (s *Service) UpdateTemplate(ctx context.Context, input UpdateTemplateInput) (*scanworkflow.Workflow, error) {
	// System templates and retired workflows are read-only.
	t, err := s.getWritableTemplate(ctx, input.TenantID, input.TemplateID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership
	tenantID, _ := shared.IDFromString(input.TenantID)
	if t.TenantID != tenantID {
		return nil, shared.NewDomainError("FORBIDDEN",
			"You can only modify templates owned by your organization",
			shared.ErrForbidden)
	}

	if input.Name != "" {
		t.Name = input.Name
	}

	if input.Description != "" {
		t.Description = input.Description
	}

	if input.Settings != nil {
		prev := t.Settings
		t.Settings = *input.Settings
		t.Settings.DeltaGating, t.Settings.ContinueOnFailedDependency = prev.DeltaGating, prev.ContinueOnFailedDependency
		t.Settings.StageBarrier = prev.StageBarrier
	}
	if input.StageBarrier != nil {
		t.Settings.StageBarrier = *input.StageBarrier
	}
	if input.DeltaGating != nil {
		t.Settings.DeltaGating = *input.DeltaGating
	}
	if input.ContinueOnFailedDependency != nil {
		t.Settings.ContinueOnFailedDependency = *input.ContinueOnFailedDependency
	}

	if len(input.Tags) > 0 {
		t.Tags = input.Tags
	}

	// Update UI positions for visual builder
	if input.UIStartPosition != nil {
		t.UIStartPosition = input.UIStartPosition
	}
	if input.UIEndPosition != nil {
		t.UIEndPosition = input.UIEndPosition
	}

	// Track activation/deactivation for audit
	var activationChange string
	if input.IsActive != nil {
		switch {
		case *input.IsActive && !t.IsActive:
			// Activating the template - validate tool references first
			// Get template with steps for validation
			templateWithSteps, err := s.templateRepo.GetWithSteps(ctx, t.ID)
			if err != nil {
				return nil, fmt.Errorf("failed to get template steps for validation: %w", err)
			}
			if err := s.ValidateToolReferences(ctx, templateWithSteps, tenantID); err != nil {
				return nil, fmt.Errorf("cannot activate scan workflow: %w", err)
			}
			t.Activate()
			activationChange = activationChangeActivated
		case *input.IsActive:
			// Already active, just confirm
			t.Activate()
		default:
			t.Deactivate()
			activationChange = activationChangeDeactivated
		}
	}

	if err := s.templateRepo.Update(ctx, t); err != nil {
		return nil, err
	}

	// Audit log: template updated
	if activationChange != "" {
		action := audit.ActionScanWorkflowUpdated
		if activationChange == activationChangeActivated {
			action = audit.ActionScanWorkflowActivated
		} else {
			action = audit.ActionScanWorkflowDeactivated
		}
		s.logAudit(ctx, AuditContext{TenantID: input.TenantID},
			NewSuccessEvent(action, audit.ResourceTypeScanWorkflow, t.ID.String()).
				WithResourceName(t.Name).
				WithMessage(fmt.Sprintf("Scan workflow '%s' %s", t.Name, activationChange)))
	} else {
		s.logAudit(ctx, AuditContext{TenantID: input.TenantID},
			NewSuccessEvent(audit.ActionScanWorkflowUpdated, audit.ResourceTypeScanWorkflow, t.ID.String()).
				WithResourceName(t.Name).
				WithMessage(fmt.Sprintf("Scan workflow '%s' updated", t.Name)))
	}

	return t, nil
}

// errSystemTemplateReadOnly refuses a tenant change to a system template.
func errSystemTemplateReadOnly() error {
	return shared.NewDomainError("FORBIDDEN",
		"System templates cannot be modified directly. Please clone it first using 'Use Template' button.",
		shared.ErrForbidden)
}

// getWritableTemplate returns a template the tenant may change: its own.
// GetTemplate also resolves the shared system templates (so every tenant can
// read and clone them); those are refused here. Deleting the Quick Scan
// template or editing its steps used to change it for every tenant, and a
// delete cascaded to every tenant's runs of it.
func (s *Service) getWritableTemplate(ctx context.Context, tenantID, templateID string) (*scanworkflow.Workflow, error) {
	t, err := s.GetTemplate(ctx, tenantID, templateID)
	if err != nil {
		return nil, err
	}
	if t.IsSystemTemplate {
		return nil, errSystemTemplateReadOnly()
	}
	if t.RetiredAt != nil {
		return nil, scanworkflow.ErrScanWorkflowRetired
	}
	return t, nil
}

// DeleteTemplate deletes a template, or retires it when it has runs: the
// run history is never deleted (research/62 SW4). It is refused while a run
// of the template is pending or running.
func (s *Service) DeleteTemplate(ctx context.Context, tenantID, templateID string) error {
	t, err := s.getWritableTemplate(ctx, tenantID, templateID)
	if err != nil {
		return err
	}

	retired, err := s.templateRepo.Remove(ctx, t.TenantID, t.ID)
	if err != nil {
		return err
	}

	msg := fmt.Sprintf("Scan workflow '%s' deleted", t.Name)
	if retired {
		msg = fmt.Sprintf("Scan workflow '%s' deleted; retired to keep its run history", t.Name)
	}
	s.logAudit(ctx, AuditContext{TenantID: tenantID},
		NewSuccessEvent(audit.ActionScanWorkflowDeleted, audit.ResourceTypeScanWorkflow, templateID).
			WithResourceName(t.Name).
			WithMessage(msg).
			WithMetadata("retired", retired))

	return nil
}

// CloneTemplateInput represents the input for cloning a template.
type CloneTemplateInput struct {
	TenantID   string `json:"tenant_id" validate:"required,uuid"`
	TemplateID string `json:"template_id" validate:"required,uuid"`
	NewName    string `json:"new_name" validate:"required,min=1,max=255"`
	ClonedBy   string `json:"cloned_by" validate:"omitempty,uuid"`
}

// CloneTemplate creates a copy of an existing template with all its steps.
// This supports cloning both tenant templates AND system templates.
func (s *Service) CloneTemplate(ctx context.Context, input CloneTemplateInput) (*scanworkflow.Workflow, error) {
	s.logger.Info("cloning scan workflow", "template_id", sanitizeLogValue(input.TemplateID), "new_name", sanitizeLogValue(input.NewName))

	// Get the original template with steps
	// System templates can be cloned by any tenant; a non-system template only
	// by the owning tenant (GetTemplateWithSteps answers not found otherwise).
	original, err := s.GetTemplateWithSteps(ctx, input.TenantID, input.TemplateID)
	if err != nil {
		return nil, err
	}

	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	// Create new template with same settings
	newTemplate, err := scanworkflow.NewWorkflow(tenantID, input.NewName, original.Description)
	if err != nil {
		return nil, err
	}

	// Copy triggers and settings
	newTemplate.Settings = original.Settings
	newTemplate.Tags = original.Tags
	newTemplate.Deactivate() // Start deactivated

	if input.ClonedBy != "" {
		clonedByID, err := shared.IDFromString(input.ClonedBy)
		if err == nil {
			newTemplate.SetCreatedBy(clonedByID)
		}
	}

	// Create the new template
	if err := s.templateRepo.Create(ctx, newTemplate); err != nil {
		return nil, err
	}

	// Clone all steps
	for _, originalStep := range original.Steps {
		step, err := scanworkflow.NewStep(newTemplate.ID, originalStep.StepKey, originalStep.Name, originalStep.StepOrder, originalStep.Capabilities)
		if err != nil {
			return nil, err
		}

		step.Description = originalStep.Description
		// A stored position is always valid; a bad one keeps the default.
		_ = step.SetUIPosition(originalStep.UIPosition.X, originalStep.UIPosition.Y)
		step.SetTool(originalStep.Tool)
		step.SetConfig(originalStep.Config)
		if err := step.SetTimeout(originalStep.TimeoutSeconds); err != nil {
			// Use default timeout if original is invalid (shouldn't happen for existing data)
			_ = step.SetTimeout(scanworkflow.DefaultTimeoutSeconds)
		}
		step.SetDependencies(originalStep.DependsOn)
		if err := step.SetCondition(originalStep.Condition); err != nil {
			// Use default condition if original is invalid (e.g., expression type)
			_ = step.SetCondition(scanworkflow.AlwaysCondition())
		}
		step.SetRetry(originalStep.MaxRetries, originalStep.RetryDelaySeconds)
		step.PreferTools = append([]string(nil), originalStep.PreferTools...)
		step.RunPolicy = originalStep.RunPolicy.Clone()

		if err := s.stepRepo.Create(ctx, step); err != nil {
			return nil, err
		}
		newTemplate.Steps = append(newTemplate.Steps, step)
	}

	if original.IsSystemTemplate {
		s.recordLineage(ctx, tenantID, newTemplate.ID, original)
	}

	// Audit log: template cloned
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID, ActorID: input.ClonedBy},
		NewSuccessEvent(audit.ActionScanWorkflowCreated, audit.ResourceTypeScanWorkflow, newTemplate.ID.String()).
			WithResourceName(newTemplate.Name).
			WithMessage(fmt.Sprintf("Scan workflow '%s' cloned from '%s'", newTemplate.Name, original.Name)).
			WithMetadata("source_template_id", input.TemplateID))

	return newTemplate, nil
}

// recordLineage keeps where a tenant's copy of a system template comes from,
// so later changes of the template are offered to it (template_update.go).
// Best effort: a copy without lineage is only never offered updates.
func (s *Service) recordLineage(ctx context.Context, tenantID, copyID shared.ID, template *scanworkflow.Workflow) {
	if s.lineage == nil || template == nil || !template.IsSystemTemplate {
		return
	}
	if err := s.lineage.SetLineage(ctx, tenantID, copyID, template.ID, scanworkflow.SpecOf(template)); err != nil {
		s.logger.Warn("scan workflow copy: lineage not recorded", "workflow_id", copyID.String(), "error", err)
	}
}
