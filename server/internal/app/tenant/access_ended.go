package tenant

// What a stricter sign-in rule ends when it is turned on: the connected
// applications, and on request the API keys, made without what the rule asks.

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// AccessEnded is what a stricter sign-in rule ended.
type AccessEnded struct {
	Connections int `json:"connections"`
	APIKeys     int `json:"api_keys"`
	// Failed: the rule is on, but ending the existing access did not work.
	Failed bool `json:"failed"`
}

// FactorAccess finds and ends the access of members without a second factor
// (auth.AuthService).
type FactorAccess interface {
	CountWithoutFactor(ctx context.Context, tenantID shared.ID, sec tenantdom.SecuritySettings) (connections, keys int, err error)
	EndWithoutFactor(ctx context.Context, tenantID, actorID shared.ID, sec tenantdom.SecuritySettings, keysToo bool) (connections, keys int, err error)
}

// SetFactorAccess wires it. Without it turning the rule on ends nothing at
// once; connections still end at their next refresh.
func (s *TenantService) SetFactorAccess(f FactorAccess) { s.factorAccess = f }

// TwoFactorImpact counts what turning on the two-factor rule in input would
// end: connections of the members it covers who have no second factor, and
// their API keys, which stay unless asked for.
func (s *TenantService) TwoFactorImpact(ctx context.Context, tenantID shared.ID, input UpdateSecuritySettingsInput) (connections, keys int, err error) {
	if s.factorAccess == nil {
		return 0, 0, nil
	}
	t, err := s.repo.GetByID(ctx, tenantID)
	if err != nil {
		return 0, 0, err
	}
	sec, err := t.SecuritySettingsStrict()
	if err != nil {
		return 0, 0, fmt.Errorf("read security settings: %w", err)
	}
	input.overlayTwoFactor(&sec)
	return s.factorAccess.CountWithoutFactor(ctx, tenantID, sec)
}

// overlayTwoFactor applies the two-factor fields the caller sent.
func (in UpdateSecuritySettingsInput) overlayTwoFactor(sec *tenantdom.SecuritySettings) {
	if in.MFARequired != nil {
		sec.MFARequired = *in.MFARequired
	}
	if in.MFARequiredForAdmins != nil {
		sec.MFARequiredForAdmins = *in.MFARequiredForAdmins
	}
	if in.SSORequireMFAEvidence != nil {
		sec.SSORequireMFAEvidence = *in.SSORequireMFAEvidence
	}
}

// tightensTwoFactor reports a change that newly asks someone for a second
// factor, or for better proof of one.
func tightensTwoFactor(before, after tenantdom.SecuritySettings) bool {
	if !after.MFARequired && !after.MFARequiredForAdmins {
		return false
	}
	return (after.MFARequired && !before.MFARequired) ||
		(after.MFARequiredForAdmins && !before.MFARequiredForAdmins && !before.MFARequired) ||
		(after.SSORequireMFAEvidence && !before.SSORequireMFAEvidence)
}

const (
	endAccessTimeout = 20 * time.Second
	endAccessTries   = 3
	endAccessWait    = 100 * time.Millisecond
)

// endAccess runs end apart from the request that turned the rule on (the
// settings are already saved, and a closed browser must not stop it), with a
// time limit, tries again on a failure, and audits the outcome either way.
func (s *TenantService) endAccess(ctx context.Context, tenantID shared.ID, actx auditapp.AuditContext, rule string,
	end func(ctx context.Context, actorID shared.ID) (connections, keys int, err error)) *AccessEnded {
	auditCtx := context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeout(auditCtx, endAccessTimeout)
	defer cancel()
	var actor shared.ID
	if id, err := shared.IDFromString(actx.ActorID); err == nil {
		actor = id
	}
	var out AccessEnded
	var err error
	for try := range endAccessTries {
		if try > 0 {
			time.Sleep(endAccessWait << try)
		}
		if out.Connections, out.APIKeys, err = end(ctx, actor); err == nil || ctx.Err() != nil {
			break
		}
		s.logger.Warn("ending access after a stricter sign-in rule failed", "tenant_id", tenantID.String(), "rule", rule, "try", try+1, "error", err)
	}
	actx.TenantID = tenantID.String()
	if err != nil {
		s.logger.Error("access was not ended after a stricter sign-in rule", "tenant_id", tenantID.String(), "rule", rule, "error", err)
		s.logAudit(auditCtx, actx, auditapp.NewFailureEvent(audit.ActionTenantSettingsUpdated, audit.ResourceTypeTenant, tenantID.String(), nil).
			WithSeverity(audit.SeverityHigh).
			WithMessage(rule+": existing connected applications and API keys could not be ended"))
		return &AccessEnded{Failed: true}
	}
	severity := audit.SeverityLow
	if out.APIKeys+out.Connections > 0 {
		severity = audit.SeverityHigh
	}
	s.logAudit(auditCtx, actx, auditapp.NewSuccessEvent(audit.ActionTenantSettingsUpdated, audit.ResourceTypeTenant, tenantID.String()).
		WithSeverity(severity).
		WithMessage(fmt.Sprintf("%s: revoked %d API keys and %d connector grants", rule, out.APIKeys, out.Connections)).
		WithMetadata("revoked_api_keys", out.APIKeys).
		WithMetadata("revoked_connector_grants", out.Connections))
	return &out
}

// endAccessFor ends what the saved change asks to end; nil when nothing.
// Asked for explicitly with the rule already on it ends what is there now:
// the second try after one that failed.
func (s *TenantService) endAccessFor(ctx context.Context, tenantID shared.ID, actx auditapp.AuditContext, input UpdateSecuritySettingsInput, before, after tenantdom.SecuritySettings) *AccessEnded {
	revoke := input.RevokeCredentialsOnSSOEnforce
	asksSSO := input.SSOEnforced != nil && *input.SSOEnforced && after.SSOEnforced
	if s.ssoStore != nil && asksSSO && ((revoke == nil && !before.SSOEnforced) || (revoke != nil && *revoke)) {
		return s.endAccess(ctx, tenantID, actx, "Required SSO", func(ctx context.Context, actor shared.ID) (int, int, error) {
			keys, grants, err := s.ssoStore.RevokeCredentials(ctx, tenantID, actor)
			return grants, keys, err
		})
	}
	if s.factorAccess != nil && (tightensTwoFactor(before, after) || input.RevokeAPIKeysWithoutFactor) {
		return s.endAccess(ctx, tenantID, actx, "Required two-factor", func(ctx context.Context, actor shared.ID) (int, int, error) {
			return s.factorAccess.EndWithoutFactor(ctx, tenantID, actor, after, input.RevokeAPIKeysWithoutFactor)
		})
	}
	return nil
}
