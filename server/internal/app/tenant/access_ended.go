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
// (auth.AuthService), and says whom a rule touches.
type FactorAccess interface {
	// PeopleUnderRule counts the people sec covers (nil: this server has no
	// two-factor sign-in) and names those who have to act.
	PeopleUnderRule(ctx context.Context, tenantID shared.ID, sec tenantdom.SecuritySettings) (*tenantdom.TwoFactorPeople, []string, error)
	// RuleRefusesSession: sec would refuse the session at its next request.
	RuleRefusesSession(ctx context.Context, sessionID string, tenantID shared.ID, sec tenantdom.SecuritySettings) (bool, error)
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
	sec, err := s.twoFactorRule(ctx, tenantID, input)
	if err != nil {
		return 0, 0, err
	}
	return s.factorAccess.CountWithoutFactor(ctx, tenantID, sec)
}

// TwoFactorPeople counts whom the two-factor rule in input would touch, and
// says whether the caller (RequesterSessionID) has to act first. nil when the
// server has no two-factor sign-in.
func (s *TenantService) TwoFactorPeople(ctx context.Context, tenantID shared.ID, input UpdateSecuritySettingsInput) (*tenantdom.TwoFactorPeople, error) {
	if s.factorAccess == nil {
		return nil, nil //nolint:nilnil // nothing to say without two-factor sign-in
	}
	sec, err := s.twoFactorRule(ctx, tenantID, input)
	if err != nil {
		return nil, err
	}
	people, _, err := s.factorAccess.PeopleUnderRule(ctx, tenantID, sec)
	if err != nil || people == nil {
		return nil, err
	}
	if people.YouToDo, err = s.factorAccess.RuleRefusesSession(ctx, input.RequesterSessionID, tenantID, sec); err != nil {
		return nil, err
	}
	return people, nil
}

// twoFactorRule is the stored sign-in rule with the caller's change on it.
func (s *TenantService) twoFactorRule(ctx context.Context, tenantID shared.ID, input UpdateSecuritySettingsInput) (tenantdom.SecuritySettings, error) {
	t, err := s.repo.GetByID(ctx, tenantID)
	if err != nil {
		return tenantdom.SecuritySettings{}, err
	}
	sec, err := t.SecuritySettingsStrict()
	if err != nil {
		return tenantdom.SecuritySettings{}, fmt.Errorf("read security settings: %w", err)
	}
	input.overlayTwoFactor(&sec)
	return sec, nil
}

// resolveTwoFactorFilter turns the filter "has to set up two-factor" into the
// people it means. Without the means to decide it lists nobody, never
// everybody.
func (s *TenantService) resolveTwoFactorFilter(ctx context.Context, tenantID shared.ID, filters *tenantdom.MemberSearchFilters) error {
	filters.Among = nil
	if filters.TwoFactor == "" {
		return nil
	}
	if filters.TwoFactor != tenantdom.MemberTwoFactorToDo {
		return fmt.Errorf("%w: unknown two-factor filter", shared.ErrValidation)
	}
	everyone, admins := false, false
	switch filters.TwoFactorRule {
	case "", tenantdom.TwoFactorRuleEveryone:
		everyone = true
	case tenantdom.TwoFactorRuleAdmins:
		admins = true
	default:
		return fmt.Errorf("%w: unknown two-factor rule", shared.ErrValidation)
	}
	filters.Among = []string{}
	if s.factorAccess == nil {
		return nil
	}
	sec, err := s.twoFactorRule(ctx, tenantID, UpdateSecuritySettingsInput{
		MFARequired: &everyone, MFARequiredForAdmins: &admins, SSORequireMFAEvidence: filters.TwoFactorProviderProof,
	})
	if err != nil {
		return err
	}
	_, toDo, err := s.factorAccess.PeopleUnderRule(ctx, tenantID, sec)
	if err != nil {
		return err
	}
	filters.Among = append(filters.Among, toDo...)
	return nil
}

// ErrSetUpYourTwoFactorFirst is returned when saving a stricter two-factor
// rule would refuse the person who saves it at their next request.
var ErrSetUpYourTwoFactorFirst = fmt.Errorf("%w: you have no second factor yet, set yours up first", shared.ErrConflict)

// guardOwnSecondFactor refuses a stricter two-factor rule that would shut out
// the person who saves it. Only a change that newly refuses their session is
// refused, so a later unrelated save still works.
func (s *TenantService) guardOwnSecondFactor(ctx context.Context, tenantID shared.ID, sessionID string, before, after tenantdom.SecuritySettings) error {
	if s.factorAccess == nil || sessionID == "" || !tightensTwoFactor(before, after) {
		return nil
	}
	refused, err := s.factorAccess.RuleRefusesSession(ctx, sessionID, tenantID, after)
	if err != nil {
		// Fail closed: nobody knows whether the owner keeps access.
		return fmt.Errorf("failed to check your own second factor: %w", err)
	}
	if !refused {
		return nil
	}
	if already, err := s.factorAccess.RuleRefusesSession(ctx, sessionID, tenantID, before); err == nil && already {
		return nil
	}
	return ErrSetUpYourTwoFactorFirst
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
