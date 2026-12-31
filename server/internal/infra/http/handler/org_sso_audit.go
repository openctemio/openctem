package handler

import (
	"context"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Organization SSO trust (SAML config, OIDC identity providers, verified
// domains) is changed from the platform admin console on the organization's
// behalf. Those changes decide who can sign in to the organization, so each
// one is written to the organization's own audit log, not only to the admin
// trail. Secrets (client secrets, certificates) are never logged: a change is
// recorded as a flag or a fingerprint.

// orgSSOAuditContext attributes an SSO change to whoever made it: the platform
// admin (actor_email "platform-admin:<email>", no actor_id) when the request
// came through the admin console, otherwise the authenticated user.
func orgSSOAuditContext(r *http.Request) audit.AuditContext {
	tenantID := middleware.GetTenantID(r.Context())
	if middleware.GetAdminUser(r.Context()) != nil {
		return adminAuditContext(r, tenantID)
	}
	return audit.AuditContext{
		TenantID:   tenantID,
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
}

// logOrgSSOEvent writes event to the organization's audit log. The change has
// already happened, so a failure is logged, not returned.
func logOrgSSOEvent(ctx context.Context, svc *audit.AuditService, log *logger.Logger, r *http.Request, event audit.AuditEvent) {
	if svc == nil {
		return
	}
	if err := svc.LogEvent(ctx, orgSSOAuditContext(r), event); err != nil {
		log.Error("failed to write organization SSO audit event", "action", string(event.Action), "error", err)
	}
}

// tellOwners tells the organization's owners about a connection change made by
// the request, which has already taken effect.
func tellOwners(r *http.Request, changes *auth.SSOChangeService, c auth.ConnectionChange) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		return
	}
	c.TenantID = tenantID
	if middleware.GetAdminUser(r.Context()) != nil {
		c.ByPlatform = true
	} else {
		c.ActorEmail = auditActorEmail(r.Context())
	}
	changes.ConnectionChanged(r.Context(), c)
}

// certificateFingerprint is the SHA-256 of a PEM/base64 certificate's
// normalized text, for recording which certificate was configured without
// storing it.
func certificateFingerprint(cert string) string {
	return auth.CertificateFingerprint(cert)
}
