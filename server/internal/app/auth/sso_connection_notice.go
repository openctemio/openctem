package auth

import (
	"context"
	"errors"
	"fmt"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// A sign-in connection decides who gets in to an organization, so every active
// owner is told when one changes, whoever changed it.
//
// Design: docs/specs/organization-sign-in-setup.md.

// ConnectionAction is what happened to a sign-in connection.
type ConnectionAction string

// The changes an owner is told of.
const (
	ConnectionAdded     ConnectionAction = "added"
	ConnectionChanged   ConnectionAction = "changed"
	ConnectionTurnedOn  ConnectionAction = "turned_on"
	ConnectionTurnedOff ConnectionAction = "turned_off"
	ConnectionRemoved   ConnectionAction = "removed"
	// ConnectionStopped: the platform administrator turned it off at once.
	// ConnectionsLocked: it locked them without turning one off.
	// ConnectionUnlocked: it lets connections be changed again.
	ConnectionStopped  ConnectionAction = "stopped"
	ConnectionsLocked  ConnectionAction = "locked"
	ConnectionUnlocked ConnectionAction = "unlocked"
)

// ConnectionProviderSAML is the Provider of a SAML connection.
const ConnectionProviderSAML = "saml"

// ConnectionChange is one change that took effect. It has no secret.
type ConnectionChange struct {
	TenantID shared.ID
	Action   ConnectionAction
	// Provider is the identity provider type, or ConnectionProviderSAML.
	Provider string
	// Name is the connection's display name (none for SAML).
	Name string
	// ActorID or ActorEmail is the member who did it. ByPlatform: a platform
	// administrator did, who is named in the audit log only.
	ActorID    shared.ID
	ActorEmail string
	ByPlatform bool
	// Reason is what the platform administrator gave (stopped, locked, unlocked). Locked:
	// owners cannot change connections until it is unlocked.
	Reason string
	Locked bool
	// CanUsePassword is set per owner: this one gets in with a password.
	CanUsePassword bool
}

// ActionOfUpdate is the action of a saved connection: turned on, turned off, or
// changed.
func ActionOfUpdate(wasOn, isOn bool) ConnectionAction {
	switch {
	case isOn && !wasOn:
		return ConnectionTurnedOn
	case wasOn && !isOn:
		return ConnectionTurnedOff
	}
	return ConnectionChanged
}

// target names the connection in English and as a message.
func (c ConnectionChange) target() (string, *notificationdom.Message) {
	if c.Provider == ConnectionProviderSAML {
		return "the SAML connection", notificationdom.Msg("sso.connection.saml")
	}
	if c.Name == "" {
		return "an identity provider", notificationdom.Msg("sso.change.target_generic")
	}
	return fmt.Sprintf("the %s %q", identityProviderNoun(c.Provider), c.Name),
		notificationdom.Msg("sso.change.target", "provider", identityProviderNounMessage(c.Provider), "name", c.Name)
}

var connectionActionWords = map[ConnectionAction]string{
	ConnectionAdded:     "was added",
	ConnectionChanged:   "was changed",
	ConnectionTurnedOn:  "was turned on",
	ConnectionTurnedOff: "was turned off",
	ConnectionRemoved:   "was removed",
}

// textKey is the action's key in the web and mail texts.
func (c ConnectionChange) textKey() string {
	if c.Action == ConnectionStopped && c.Locked {
		return "stopped_locked"
	}
	return string(c.Action)
}

// what is the change in English.
func (c ConnectionChange) what(target string) string {
	switch {
	case c.Action == ConnectionsLocked:
		return "the sign-in connections were locked. Reason: " + c.Reason
	case c.Action == ConnectionUnlocked:
		return "the sign-in connections were unlocked. Reason: " + c.Reason
	case c.Action == ConnectionStopped && c.Locked:
		return target + " was turned off and the sign-in connections are locked. Reason: " + c.Reason
	case c.Action == ConnectionStopped:
		return target + " was turned off. Reason: " + c.Reason
	}
	return target + " " + connectionActionWords[c.Action]
}

// ConnectionChanged tells every active owner of the organization, in the app and
// by mail, the one who made the change included. The change has already
// happened: what cannot be delivered is logged and stops nothing.
func (s *SSOChangeService) ConnectionChanged(ctx context.Context, c ConnectionChange) {
	if s == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	c.Name = safetext.Name(c.Name)
	c.Reason = safetext.SingleLine(c.Reason, safetext.MaxInlineRunes)
	owners, err := s.owners.ListActiveOwners(ctx, c.TenantID)
	if err != nil {
		s.logger.Error("list owners for a sign-in connection change", "tenant_id", c.TenantID.String(), "error", err)
		return
	}
	for _, o := range owners {
		if c.ActorEmail == "" && !c.ActorID.IsZero() && o.UserID == c.ActorID {
			c.ActorEmail = o.Email
		}
	}
	orgName := c.TenantID.String()
	if s.tenants != nil {
		if t, terr := s.tenants.GetByID(ctx, c.TenantID); terr == nil && t != nil {
			orgName = safetext.Name(t.Name())
		}
	}

	who := c.ActorEmail
	var whoParam any = who
	switch {
	case c.ByPlatform:
		who, whoParam = "a platform administrator", notificationdom.Msg("sso.platform_admin")
	case who == "":
		who, whoParam = "a member of the organization", notificationdom.Msg("sso.connection.member")
	}
	target, targetMsg := c.target()
	action := notificationdom.Msg("sso.connection."+c.textKey(), "target", targetMsg)
	if c.Reason != "" {
		action.Params["reason"] = c.Reason
	}
	msg := notificationdom.Msg("sso.connection_changed", "org", orgName, "actor", whoParam,
		"action", action)
	body := fmt.Sprintf("Change: %s. Made by: %s. If you did not expect this, check the sign-in settings and the audit log.",
		c.what(target), who)
	for _, o := range owners {
		uid := o.UserID
		if s.inApp != nil {
			if err := s.inApp.Notify(ctx, notificationdom.NotificationParams{
				TenantID:         c.TenantID,
				Audience:         notificationdom.AudienceUser,
				AudienceID:       &uid,
				NotificationType: notificationdom.TypeSSOConnectionChanged,
				Title:            "The sign-in of " + orgName + " changed",
				Body:             body,
				Message:          msg,
				Severity:         notificationdom.SeverityHigh,
				ResourceType:     "tenant",
				ResourceID:       &c.TenantID,
				URL:              weblink.SignInSingleSignOn,
			}); err != nil {
				s.logger.Error("notify owner of a sign-in connection change", "tenant_id", c.TenantID.String(), "error", err)
			}
		}
		if s.mailer != nil && o.Email != "" {
			c.CanUsePassword = o.CanUsePassword
			s.mailer.NotifySSOConnectionChanged(ctx, c.TenantID.String(), o.Email, safetext.Name(o.Name), orgName, c)
		}
	}
}

// connectionChangeOf is what approving write does to the live connections, read
// before it is applied. ok is false for a change that is not about a connection.
func (s *SSOChangeService) connectionChangeOf(ctx context.Context, tenantID shared.ID, write ssochange.LiveWrite) (c ConnectionChange, ok bool) {
	c.TenantID = tenantID
	switch {
	case write.SAML != nil:
		c.Provider = ConnectionProviderSAML
		c.Action = ConnectionAdded
		if before, err := s.saml.GetConfig(ctx, tenantID); err == nil && before != nil {
			c.Action = ActionOfUpdate(before.Enabled(), write.SAML.Enabled())
		} else if err != nil && !errors.Is(err, samldom.ErrNotFound) {
			c.Action = ConnectionChanged
		}
	case write.IdPCreate != nil:
		c.Provider, c.Name, c.Action = string(write.IdPCreate.Provider()), write.IdPCreate.DisplayName(), ConnectionAdded
	case write.IdPUpdate != nil:
		c.Provider, c.Name, c.Action = string(write.IdPUpdate.Provider()), write.IdPUpdate.DisplayName(), ConnectionChanged
		if before, err := s.sso.GetProvider(ctx, tenantID.String(), write.IdPUpdate.ID()); err == nil && before != nil {
			c.Action = ActionOfUpdate(before.IsActive(), write.IdPUpdate.IsActive())
		}
	default:
		return c, false
	}
	return c, true
}
