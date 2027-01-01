package server

import (
	"context"
	"errors"
	"html"
	"time"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/finding"
	retestcheckapp "github.com/openctemio/openctem/server/internal/app/retestcheck"
	scangovapp "github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/safego"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// scopeTOTP is the fresh authenticator check for an owner's own approval of
// a scope entry (RFC-054 §7), in the scope service's error terms.
type scopeTOTP struct {
	auth *auth.AuthService
	// reverify: without a code, a recent re-verification with any factor
	// (research note 549 OD-11); nil refuses a missing code.
	reverify shared.RecentAuthGate
}

var _ scopeapp.TOTPVerifier = scopeTOTP{}

func (v scopeTOTP) VerifyFreshTOTP(ctx context.Context, userID, tenantID, code string) error {
	if code == "" {
		if v.reverify == nil {
			return scopedom.ErrSelfApprovalBadCode
		}
		return stepup.Require(ctx, v.reverify, userID, stepup.TierCritical)
	}
	err := v.auth.VerifyFreshTOTP(ctx, userID, tenantID, code)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrTOTPNotEnrolled):
		return scopedom.ErrSelfApprovalNeedsTOTP
	case errors.Is(err, auth.ErrStepUpFailed), errors.Is(err, auth.ErrAccountLocked):
		return scopedom.ErrSelfApprovalBadCode
	}
	return err
}

// scopeApprovalMailer emails scope approval requests through the
// organization's SMTP (or the system's). Asynchronous: the request must not
// wait on SMTP.
type scopeApprovalMailer struct {
	email *auth.EmailService
	log   *logger.Logger
}

var _ scopeapp.ApprovalMailer = scopeApprovalMailer{}

func (m scopeApprovalMailer) SendScopeApprovalMail(_ context.Context, tenantID string, to []string, subject, htmlBody string) {
	if m.email == nil || len(to) == 0 {
		return
	}
	safego.Go(m.log, "mail_scope_approval", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := m.email.SendReport(ctx, tenantID, to, subject, htmlBody); err != nil {
			m.log.Warn("scope approval email failed", "error", logger.SanitizeError(err))
		}
	})
}

// wireScopeApprovers gives the scope service its approver directory, the
// authenticator check, the approval emails and the channels.
func wireScopeApprovers(svc *Services, repos *Repositories, dir *postgres.ScopeActorRepository, webBaseURL string, log *logger.Logger) {
	// What a connector set up by a member without access to all assets syncs
	// waits until somebody with that access confirms it.
	if svc.Integration != nil && svc.Scope != nil && repos != nil {
		svc.Integration.SetConnectorScope(svc.Scope, dir, repos.Integration)
	}
	if svc.Scope == nil {
		return
	}
	if svc.EASMNetworkSeeds != nil {
		svc.EASMNetworkSeeds.SetFullAccess(svc.Scope)
	}
	// The platform policy for scan approval and the organization's scan
	// approval mode (RFC-073): scope entries need approval only in Strict;
	// an unreadable mode counts as Strict for them.
	if repos != nil && repos.ScanPolicy != nil {
		svc.ScanPolicy = scanpolicy.NewService(repos.ScanPolicy, repos.AdminAuditLog, repos.Admin,
			scopePolicyMailer{email: svc.Email, log: log}, svc.Scope, log)
		svc.ScanPolicy.SetPlatformChanges(svc.PlatformChanges)
		if svc.Tenant != nil {
			svc.ScanPolicy.SetSettings(svc.Tenant)
			// The organization owner's shared sensor opt-out (RFC-100 §5).
			svc.ScanPolicy.SetSharedSensorsOptOut(svc.Tenant)
		}
		svc.Scope.SetGovernance(svc.ScanPolicy)
		// Verified domain before platform sensors scan (RFC-054 §8.1): a
		// platform setting, read at each check (cached briefly).
		if svc.Scan != nil {
			svc.Scan.SetProofPolicy(svc.ScanPolicy)
		}
		// Scope entry tier ceilings are in force only in Strict: the
		// dispatch gate reads the mode, and a mode change that crosses
		// Strict is recorded with the job signer's ledger.
		svc.ScanPolicy.SetTierCeilings(svc.Scope)
		wireScanApprovalHold(svc, repos)
		if svc.ActiveGate != nil {
			svc.ActiveGate.SetTierPolicy(svc.ScanPolicy)
			// Unclassified assets (RFC-054 §16): the organization's setting,
			// off under Strict; an unreadable setting is off.
			if svc.Tenant != nil {
				gov, tenants := svc.ScanPolicy, svc.Tenant
				svc.ActiveGate.SetUnclassified(func(ctx context.Context, tenantID shared.ID) (string, error) {
					mode, _ := gov.ScanGovernanceMode(ctx, tenantID)
					ss, err := tenants.GetScopeSettings(ctx, tenantID.String())
					if err != nil || ss == nil {
						return tenantdom.UnclassifiedOff, err
					}
					return scangov.UnclassifiedMode(mode, ss.Unclassified()), nil
				}, repos.Attribution)
			}
		}

		wireScanGovernance(svc, repos, log)
	}
	var totp scopeapp.TOTPVerifier
	if svc.Auth != nil {
		totp = scopeTOTP{auth: svc.Auth}
	}
	var mail scopeapp.ApprovalMailer
	if svc.Email != nil {
		mail = scopeApprovalMailer{email: svc.Email, log: log}
	}
	var channels scopeapp.ChannelNotifier
	if svc.Outbox != nil {
		channels = svc.Outbox
	}
	svc.Scope.SetApprovers(dir, totp, mail, channels, webBaseURL)
	if svc.Audit != nil {
		svc.Scope.SetAuditor(svc.Audit)
	}
}

// wireScanApprovalHold tells the owners of organizations whose scan approval
// the platform kept off when their own choice applies again.
func wireScanApprovalHold(svc *Services, repos *Repositories) {
	if svc.Notification == nil || svc.Audit == nil || repos.Tenant == nil {
		return
	}
	var mail scanpolicy.HoldMailer
	if svc.Email != nil {
		mail = scanApprovalHoldMailer{email: svc.Email, tenants: repos.Tenant}
	}
	svc.ScanPolicy.SetHoldNotices(repos.Tenant, svc.Notification, mail, svc.Audit)
}

// scanApprovalHoldMailer names the organization in the email: an owner may own
// several.
type scanApprovalHoldMailer struct {
	email   *auth.EmailService
	tenants *postgres.TenantRepository
}

func (m scanApprovalHoldMailer) NotifyScanApprovalHold(ctx context.Context, tenantID shared.ID, to, name string, mode scangov.Mode, until time.Time, last bool) {
	t, err := m.tenants.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		return // the in-app notice was delivered
	}
	m.email.NotifyScanApprovalHold(ctx, to, name, t.Name(), mode, until, last)
}

// scopePolicyMailer emails the other platform administrators when the scan
// approval policy changes (asynchronous; the service also writes a WARN line
// with alert=scan_approval_policy_changed for log-based alerting).
type scopePolicyMailer struct {
	email *auth.EmailService
	log   *logger.Logger
}

var _ scanpolicy.Mailer = scopePolicyMailer{}

func (m scopePolicyMailer) NotifyScopePolicyChanged(_ context.Context, to []string, subject, body string) {
	if m.email == nil || !m.email.IsConfigured() || len(to) == 0 {
		return
	}
	safego.Go(m.log, "mail_scope_policy_change", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := m.email.SendReport(ctx, "", to, subject, "<p>"+html.EscapeString(body)+"</p>"); err != nil {
			m.log.Warn("scan policy email failed", "error", logger.SanitizeError(err))
		}
	})
}

// wireScanGovernance builds scan approval governance (RFC-073): the settings,
// the approval requests, the approver directory, the authenticator check for
// an owner's own approval, notifications and audit, and the gate every scan
// run passes.
func wireScanGovernance(svc *Services, repos *Repositories, log *logger.Logger) {
	if svc.Tenant == nil {
		return
	}
	svc.ScanGovernance = scangovapp.NewService(svc.ScanPolicy, svc.Tenant, log)
	svc.ScanGovernance.SetTierCeilings(svc.Scope)
	svc.ScanGovernance.SetScopeLeftovers(svc.Scope)
	if repos.ScanApproval != nil {
		svc.ScanGovernance.SetRequests(repos.ScanApproval)
		var totp scangovapp.TOTPVerifier
		if svc.Auth != nil {
			totp = scopeTOTP{auth: svc.Auth}
		}
		svc.ScanGovernance.SetApprovers(repos.ScanApproval, totp)
		svc.ScanGovernance.SetRequesters(repos.ScanApproval, svc.Tenant)
	}
	if svc.Notification != nil {
		svc.ScanGovernance.SetNotifier(svc.Notification)
	}
	if svc.Audit != nil {
		svc.ScanGovernance.SetAudit(svc.Audit)
	}
	if svc.Scan != nil {
		svc.ScanGovernance.SetScans(svc.Scan)
		svc.ScanGovernance.SetScanLister(svc.Scan)
		svc.Scan.SetApprovalGate(svc.ScanGovernance, repos.ScanApproval)
	}
	// Intrusive retest checks follow the same scan approval: under Off the
	// author approves their own check, under On the rules decide, under
	// Strict a second person.
	if svc.RetestCheck != nil {
		var assets retestcheckapp.AssetReader
		if repos.Asset != nil {
			assets = repos.Asset
		}
		svc.RetestCheck.SetScanApproval(svc.ScanGovernance, assets)
	}
}

// findingApprovalMailer emails finding approval requests through the
// organization's SMTP (or the system's), asynchronously.
type findingApprovalMailer struct {
	email *auth.EmailService
	log   *logger.Logger
}

var _ finding.FindingApprovalMailer = findingApprovalMailer{}

func (m findingApprovalMailer) SendFindingApprovalMail(_ context.Context, tenantID string, to []string, subject, htmlBody string) {
	if m.email == nil || len(to) == 0 {
		return
	}
	safego.Go(m.log, "mail_finding_approval", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := m.email.SendReport(ctx, tenantID, to, subject, htmlBody); err != nil {
			m.log.Warn("finding approval email failed", "error", logger.SanitizeError(err))
		}
	})
}

// wireFindingApprovers tells the members who may approve a finding
// false-positive or accepted-risk request about it (in-app and email).
func wireFindingApprovers(svc *Services, repos *Repositories, dir *postgres.ScopeActorRepository, webBaseURL string, log *logger.Logger) {
	if svc.Vulnerability == nil || dir == nil {
		return
	}
	var inApp finding.ApprovalInApp
	if svc.Notification != nil {
		inApp = svc.Notification
	}
	var mail finding.FindingApprovalMailer
	if svc.Email != nil {
		mail = findingApprovalMailer{email: svc.Email, log: log}
	}
	svc.Vulnerability.SetApprovalNotifier(dir, inApp, mail, webBaseURL)
	// Muting the digest notification type opts a member out of the digest.
	if repos != nil && repos.Notification != nil {
		svc.Vulnerability.SetApprovalDigestPreferences(repos.Notification)
	}
	// The sole member's own approval: the owner check, a fresh authenticator
	// code, and the backup contact from the organization's settings.
	var totp finding.ApprovalTOTPVerifier
	if svc.Auth != nil {
		totp = freshTOTP{auth: svc.Auth,
			notEnrolled: vulnerability.ErrSoloApprovalNeedsTOTP, badCode: vulnerability.ErrSoloApprovalBadCode}
	}
	var settings finding.ApprovalSettingsReader
	if svc.Tenant != nil {
		settings = svc.Tenant
	}
	svc.Vulnerability.SetSoloApproval(dir, totp, settings)
	// Four-eyes on verifying a resolved finding.
	svc.Vulnerability.SetVerifierDirectory(dir)
}

// freshTOTP is the fresh authenticator check of an owner's own approval of
// an exposure disposition or a suppression rule, answering the caller's own
// errors for "no authenticator" and "bad code".
type freshTOTP struct {
	auth        *auth.AuthService
	notEnrolled error
	badCode     error
	// reverify: without a code, a recent re-verification with any factor
	// (research note 549 OD-11); nil refuses a missing code.
	reverify shared.RecentAuthGate
}

func (v freshTOTP) VerifyFreshTOTP(ctx context.Context, userID, tenantID, code string) error {
	if code == "" {
		if v.reverify == nil {
			return v.badCode
		}
		return stepup.Require(ctx, v.reverify, userID, stepup.TierCritical)
	}
	err := v.auth.VerifyFreshTOTP(ctx, userID, tenantID, code)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrTOTPNotEnrolled):
		return v.notEnrolled
	case errors.Is(err, auth.ErrStepUpFailed), errors.Is(err, auth.ErrAccountLocked):
		return v.badCode
	}
	return err
}

// wireSelfApprovalTOTP gives the exposure disposition gate and the
// suppression service the authenticator check an owner's own approval needs.
// Without it every own approval is refused (fail closed).
func wireSelfApprovalTOTP(svc *Services) {
	if svc.Auth == nil {
		return
	}
	if svc.Exposure != nil {
		svc.Exposure.SetDispositionTOTP(freshTOTP{auth: svc.Auth,
			notEnrolled: exposuredom.ErrDispositionSelfApprovalNeedsTOTP, badCode: exposuredom.ErrDispositionSelfApprovalBadCode})
	}
	if svc.Suppression != nil {
		svc.Suppression.SetTOTPVerifier(freshTOTP{auth: svc.Auth,
			notEnrolled: suppression.ErrSelfApprovalNeedsTOTP, badCode: suppression.ErrSelfApprovalBadCode})
	}
}

// emergingThreatMailer e-mails the emerging-threat digest through the
// organization's SMTP (or the system's), asynchronously.
type emergingThreatMailer struct {
	email *auth.EmailService
	log   *logger.Logger
}

func (m emergingThreatMailer) SendEmergingThreatMail(_ context.Context, tenantID string, to []string, subject, htmlBody string) {
	if m.email == nil || len(to) == 0 {
		return
	}
	safego.Go(m.log, "mail_emerging_threat", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := m.email.SendReport(ctx, tenantID, to, subject, htmlBody); err != nil {
			m.log.Warn("emerging threat digest email failed", "error", logger.SanitizeError(err))
		}
	})
}

// wireSelfApprovalReverify lets an owner's own approval (a finding, an
// exposure disposition, a suppression rule, a scope entry) be proven with a
// recent re-verification of any factor when no authenticator code is sent
// (research note 549 OD-11): the verifiers wired above, with the gate.
func wireSelfApprovalReverify(svc *Services, gate shared.RecentAuthGate) {
	if svc.Auth == nil {
		return
	}
	if svc.Exposure != nil {
		svc.Exposure.SetDispositionTOTP(freshTOTP{auth: svc.Auth, reverify: gate,
			notEnrolled: exposuredom.ErrDispositionSelfApprovalNeedsTOTP, badCode: exposuredom.ErrDispositionSelfApprovalBadCode})
	}
	if svc.Suppression != nil {
		svc.Suppression.SetTOTPVerifier(freshTOTP{auth: svc.Auth, reverify: gate,
			notEnrolled: suppression.ErrSelfApprovalNeedsTOTP, badCode: suppression.ErrSelfApprovalBadCode})
	}
	if svc.Vulnerability != nil {
		svc.Vulnerability.SetSoloApprovalVerifier(freshTOTP{auth: svc.Auth, reverify: gate,
			notEnrolled: vulnerability.ErrSoloApprovalNeedsTOTP, badCode: vulnerability.ErrSoloApprovalBadCode})
	}
	if svc.Scope != nil {
		svc.Scope.SetSelfApprovalVerifier(scopeTOTP{auth: svc.Auth, reverify: gate})
	}
}
