package tenant

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// ExternalFromHomeLister lists a host's active external members homed in one
// organization (TenantRepository.ListActiveExternalFromHome).
type ExternalFromHomeLister interface {
	ListActiveExternalFromHome(ctx context.Context, host, home shared.ID) ([]*tenantdom.Membership, error)
}

// SuspendExternalMembersFromHome suspends, in host only, every active external
// member homed in home (the trust between them ended). Each suspension cuts
// that member's access to host, ends the sessions host's IdP signed in, and
// is audited; administrators of host are told once. Returns how many were
// suspended.
func (s *TenantService) SuspendExternalMembersFromHome(ctx context.Context, host, home shared.ID, reason string) (int, error) {
	lister, ok := s.repo.(ExternalFromHomeLister)
	if !ok {
		return 0, nil
	}
	members, err := lister.ListActiveExternalFromHome(ctx, host, home)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, m := range members {
		if err := s.suspendExternalMember(ctx, m, reason); err != nil {
			s.logger.Warn("failed to suspend an external member",
				"tenant_id", host.String(), "membership_id", m.ID().String(), "error", err)
			continue
		}
		done++
	}
	if done > 0 {
		s.notifyAdminsMsg(ctx, host, notificationdom.Msg("trust.members_suspended", "count", done), "External members suspended",
			suspendedMembersBody(done),
			notificationdom.SeverityMedium)
	}
	return done, nil
}

func (s *TenantService) suspendExternalMember(ctx context.Context, m *tenantdom.Membership, reason string) error {
	if err := m.SuspendExternal(reason); err != nil {
		return err
	}
	var err error
	if s.lifecycle != nil {
		_, err = s.lifecycle.Disable(ctx, m)
	} else {
		err = s.repo.UpdateMembershipStatus(ctx, m)
	}
	if err != nil {
		return err
	}
	s.cutAccess(ctx, m.TenantID().String(), m.UserID().String())
	s.logAudit(ctx, auditapp.AuditContext{TenantID: m.TenantID().String(), ActorEmail: "system:" + reason},
		auditapp.NewSuccessEvent(audit.ActionMemberSuspended, audit.ResourceTypeMembership, m.ID().String()).
			WithSeverity(audit.SeverityMedium).
			WithMessage("External member suspended").
			WithMetadata("user_id", m.UserID().String()).
			WithMetadata("reason", reason))
	return nil
}

// NotifyAdmins tells every active owner and administrator of tenantID,
// in-app (best effort).
func (s *TenantService) NotifyAdmins(ctx context.Context, tenantID shared.ID, title, body, severity string) {
	s.notifyAdminsMsg(ctx, tenantID, nil, title, body, severity)
}

// NotifyAdminsMsg is NotifyAdmins with the language-neutral message the web
// renders from its catalogs (nil leaves the English text only).
func (s *TenantService) NotifyAdminsMsg(ctx context.Context, tenantID shared.ID, msg *notificationdom.Message, title, body, severity string) {
	s.notifyAdminsMsg(ctx, tenantID, msg, title, body, severity)
}

// NotifyAdminsAuditMsg is NotifyAdminsMsg for something the audit log shows
// in full: the notice leads there.
func (s *TenantService) NotifyAdminsAuditMsg(ctx context.Context, tenantID shared.ID, msg *notificationdom.Message, title, body string) {
	s.notifyAdminsAboutMsg(ctx, tenantID, adminNotice{
		Type: notificationdom.TypeSystemAlert, ResourceType: "audit_log", URL: "/settings/audit-log",
	}, msg, title, body, notificationdom.SeverityHigh)
}

// TenantName returns an organization's display name (empty when unknown).
func (s *TenantService) TenantName(ctx context.Context, tenantID shared.ID) string {
	t, err := s.repo.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		return ""
	}
	return t.Name()
}

// suspendedMembersBody words the notice with a count that agrees with its verb.
func suspendedMembersBody(n int) string {
	if n == 1 {
		return "1 member from an organization you no longer trust was suspended. Open Members to review them."
	}
	return notifymsg.Count(n) + " members from an organization you no longer trust were suspended. Open Members to review them."
}
