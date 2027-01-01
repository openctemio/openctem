package auth

import (
	"context"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// A setup an organization prepares is announced to its owners when it waits for
// one of them, and to its preparer when an owner sends it back.
//
// Design: docs/specs/organization-sign-in-own-provider.md.

// DraftNotice is what a notice about a prepared setup says. It has no secret.
type DraftNotice struct {
	TenantID shared.ID
	// Provider is the identity provider type.
	Provider string
	// PreparedBy is who saved the setup, and PreparedByName their name: empty
	// for someone who is no longer a member.
	PreparedBy     shared.ID
	PreparedByName string
	// ActorID is who tested the setup, or who sent it back.
	ActorID shared.ID
}

// DraftWaiting tells every active owner, the tester excepted, that a setup
// waits for one of them, in the app and by mail. What cannot be delivered is
// logged and stops nothing.
func (s *SSOChangeService) DraftWaiting(ctx context.Context, n DraftNotice) {
	if s == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	n.PreparedByName = safetext.Name(n.PreparedByName)
	owners, err := s.owners.ListActiveOwners(ctx, n.TenantID)
	if err != nil {
		s.logger.Error("list owners for a waiting sign-in setup", "tenant_id", n.TenantID.String(), "error", err)
		return
	}
	orgName := s.organizationName(ctx, n.TenantID)
	name, nameParam := draftPerson(n.PreparedByName)
	provider := draftProvider(n.Provider)
	for _, o := range owners {
		if o.UserID == n.ActorID {
			continue
		}
		uid := o.UserID
		s.draftNotify(ctx, n.TenantID, uid,
			"Sign-in with "+provider+" awaits your approval",
			name+" prepared sign-in with "+provider+". Review it, then turn it on.",
			notificationdom.Msg("sso.draft_waiting", "name", nameParam, "provider", provider),
			notificationdom.SeverityHigh)
		if s.mailer != nil && o.Email != "" {
			s.mailer.NotifySSODraftWaiting(ctx, n.TenantID.String(), o.Email, safetext.Name(o.Name), orgName, n.PreparedByName, n.Provider)
		}
	}
}

// DraftSentBack tells the preparer, in the app, that an owner sent the setup
// back. Someone who is no longer a member is told nothing.
func (s *SSOChangeService) DraftSentBack(ctx context.Context, n DraftNotice) {
	if s == nil || n.PreparedByName == "" || n.PreparedBy.IsZero() || n.PreparedBy == n.ActorID {
		return
	}
	ctx = context.WithoutCancel(ctx)
	ownerName := ""
	owners, err := s.owners.ListActiveOwners(ctx, n.TenantID)
	if err != nil {
		s.logger.Error("name the owner who sent a sign-in setup back", "tenant_id", n.TenantID.String(), "error", err)
	}
	for _, o := range owners {
		if o.UserID == n.ActorID {
			ownerName = safetext.Name(o.Name)
		}
	}
	name, nameParam := draftPerson(ownerName)
	provider := draftProvider(n.Provider)
	s.draftNotify(ctx, n.TenantID, n.PreparedBy,
		"The "+provider+" setup was sent back",
		name+" sent back the "+provider+" setup.",
		notificationdom.Msg("sso.draft_sent_back", "name", nameParam, "provider", provider),
		notificationdom.SeverityMedium)
}

// draftNoticeResource is what an in-app notice about a setup points at.
const draftNoticeResource = "tenant"

func (s *SSOChangeService) draftNotify(ctx context.Context, tenantID, userID shared.ID, title, body string, msg *notificationdom.Message, severity string) {
	if s.inApp == nil {
		return
	}
	if err := s.inApp.Notify(ctx, notificationdom.NotificationParams{
		TenantID:         tenantID,
		Audience:         notificationdom.AudienceUser,
		AudienceID:       &userID,
		NotificationType: notificationdom.TypeSSOChangePending,
		Title:            title,
		Body:             body,
		Message:          msg,
		Severity:         severity,
		ResourceType:     draftNoticeResource,
		ResourceID:       &tenantID,
		URL:              weblink.SignInSingleSignOn,
	}); err != nil {
		s.logger.Error("notify about a sign-in setup", "tenant_id", tenantID.String(), "error", err)
	}
}

func (s *SSOChangeService) organizationName(ctx context.Context, tenantID shared.ID) string {
	if s.tenants != nil {
		if t, err := s.tenants.GetByID(ctx, tenantID); err == nil && t != nil {
			return safetext.Name(t.Name())
		}
	}
	return tenantID.String()
}

// draftPerson names a person in English and as a message value.
func draftPerson(name string) (string, any) {
	if name == "" {
		return "A member of the organization", notificationdom.Msg("sso.connection.member")
	}
	return name, name
}

func draftProvider(id string) string {
	if label := identityproviderdom.Provider(id).Label(); label != "" {
		return label
	}
	return id
}
