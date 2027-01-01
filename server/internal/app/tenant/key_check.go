package tenant

import (
	"context"
	"fmt"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Whether keys found in source code are checked to still work
// (SecuritySettings.CheckLeakedKeys). Only the organization's owner turns it
// on; the server can forbid it for everyone and has no way to turn it on.

// ErrKeyCheckForbidden refuses turning key checking on while the server
// forbids it.
var ErrKeyCheckForbidden = fmt.Errorf("%w: the server administrator has turned off checking whether keys still work", shared.ErrForbidden)

const keyCheckURL = "/settings/leaked-credentials"

// SetKeyCheckForbidden sets the server-wide ban on checking keys.
func (s *TenantService) SetKeyCheckForbidden(forbidden bool) { s.keyCheckForbidden = forbidden }

// KeyCheckForbidden reports whether the server forbids checking keys.
func (s *TenantService) KeyCheckForbidden() bool { return s.keyCheckForbidden }

// KeyCheckOn reports whether keys of this organization may be checked: its
// owner turned it on and the server does not forbid it. An organization that
// cannot be read is off.
func (s *TenantService) KeyCheckOn(ctx context.Context, tenantID shared.ID) bool {
	if s.keyCheckForbidden {
		return false
	}
	t, err := s.repo.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		return false
	}
	return t.TypedSettings().Security.CheckLeakedKeys
}

const keyCheckVerbOff = "off"

// keyCheckChanged records a change of the switch and tells the other owners
// and administrators. Nothing happens when the value did not change.
func (s *TenantService) keyCheckChanged(ctx context.Context, tenantID string, actx auditapp.AuditContext, from, to bool) {
	if from == to {
		return
	}
	verb, code := keyCheckVerbOff, "settings.key_check_off"
	if to {
		verb, code = "on", "settings.key_check_on"
	}
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionTenantKeyCheckChanged, audit.ResourceTypeTenant, tenantID).
		WithSeverity(audit.SeverityCritical).
		WithMessage("Checking whether leaked keys still work turned "+verb).
		WithMetadata("from", from).
		WithMetadata("to", to))

	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	who, named := someAdministrator, ""
	if s.userInfoProvider != nil {
		if uid, err := shared.IDFromString(actx.ActorID); err == nil {
			if name, err := s.userInfoProvider.GetUserNameByID(ctx, uid); err == nil && name != "" {
				who, named = name, name
			}
		}
	}
	s.notifyAdminsAboutMsg(ctx, tid, adminNotice{
		Type: notificationdom.TypeSystemAlert, ResourceType: resourceTenantSettings, URL: keyCheckURL, Except: actx.ActorID,
	}, notificationdom.Msg(code, paramWho, actorParam(named)),
		"Leaked key checking turned "+verb,
		who+" turned "+verb+" checking whether keys found in source code still work.",
		notificationdom.SeverityHigh)
}
