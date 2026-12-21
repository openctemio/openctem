package tenant

import (
	"context"
	"fmt"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// GetOwnerConfirmationSettings returns the organization's owner confirmation
// policy (the zero value means on, every 180 days).
func (s *TenantService) GetOwnerConfirmationSettings(ctx context.Context, tenantID string) (*tenantdom.OwnerConfirmationSettings, error) {
	parsedID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	t, err := s.repo.GetByID(ctx, parsedID)
	if err != nil {
		return nil, err
	}
	oc := t.TypedSettings().OwnerConfirmation
	return &oc, nil
}

// UpdateOwnerConfirmationSettings replaces the policy and audits the
// before/after values.
func (s *TenantService) UpdateOwnerConfirmationSettings(ctx context.Context, tenantID string, oc tenantdom.OwnerConfirmationSettings, actx auditapp.AuditContext) (*tenantdom.OwnerConfirmationSettings, error) {
	if err := oc.Validate(); err != nil {
		return nil, err
	}
	var before tenantdom.OwnerConfirmationSettings
	t, err := s.writeSettingsSection(ctx, tenantID, tenantdom.SectionOwnerConfirmation, func(t *tenantdom.Tenant) error {
		before = t.TypedSettings().OwnerConfirmation
		return t.UpdateOwnerConfirmationSettings(oc)
	})
	if err != nil {
		return nil, err
	}
	actx.TenantID = tenantID
	after := t.TypedSettings().OwnerConfirmation
	event := auditapp.NewSuccessEvent(audit.ActionTenantOwnerConfirmationUpdated, audit.ResourceTypeTenant, tenantID).
		WithChanges(auditapp.DiffChanges(before, after)).
		WithMessage("Owner confirmation settings updated").
		WithMetadata("enabled", after.Enabled()).
		WithMetadata("interval_days", after.EffectiveIntervalDays())
	s.logAudit(ctx, actx, event)
	return &after, nil
}
