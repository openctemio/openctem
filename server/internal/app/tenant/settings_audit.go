package tenant

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/weblink"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// securityChangeSeverity grades a security-settings change for the audit log.
// A change that weakens the organization's protection is High or Critical so
// it stands out in the log and in alerting; a change that tightens it, or is
// neutral, is Medium.
//
//   - Critical: 2FA requirement turned off, SSO enforcement turned off, the IP
//     allowlist emptied (any network may connect again).
//   - High: IP allowlist widened (entries added), allowed email domains
//     widened or removed, email verification set to "never", the private
//     target local-policy requirement turned off, the administrators'
//     two-factor requirement turned off (while 2FA is not required of
//     everyone), the personal-account policy made less strict, JIT approval
//     turned off, a sign-in exception added, required scan identification
//     turned off.
func securityChangeSeverity(before, after tenantdom.SecuritySettings) audit.Severity {
	switch {
	case before.MFARequired && !after.MFARequired,
		before.SSOEnforced && !after.SSOEnforced,
		len(before.IPWhitelist) > 0 && len(after.IPWhitelist) == 0,
		!before.AllowSensorInteractsh && after.AllowSensorInteractsh,
		!before.AllowSensorCustomTemplates && after.AllowSensorCustomTemplates,
		before.CheckLeakedKeys != after.CheckLeakedKeys:
		return audit.SeverityCritical
	case widensNetworks(before.IPWhitelist, after.IPWhitelist) && len(before.IPWhitelist) > 0,
		len(before.AllowedDomains) > 0 && (len(after.AllowedDomains) == 0 || addsEntries(before.AllowedDomains, after.AllowedDomains)),
		before.EmailVerificationMode != tenantdom.EmailVerificationNever && after.EmailVerificationMode == tenantdom.EmailVerificationNever,
		before.RequireSensorLocalPolicyForPrivateTargets && !after.RequireSensorLocalPolicyForPrivateTargets,
		before.ForbidToolInsecureTLS && !after.ForbidToolInsecureTLS,
		// Scans no longer have to identify themselves on every request.
		before.ToolHTTPIdentificationRequired && !after.ToolHTTPIdentificationRequired,
		// Opening who may be invited, or dropping the required end of access.
		before.EffectiveInvitees() != tenantdom.InviteesAny && after.EffectiveInvitees() == tenantdom.InviteesAny,
		before.ExternalAccessEndRequired && !after.ExternalAccessEndRequired,
		before.MFARequiredForAdmins && !after.MFARequiredForAdmins && !after.MFARequired,
		personalPolicyRank(after.PersonalAccounts) < personalPolicyRank(before.PersonalAccounts),
		before.JITRequiresApproval && !after.JITRequiresApproval,
		before.SSORequireMFAEvidence && !after.SSORequireMFAEvidence,
		// High-risk automations and AI knowledge no longer need a second person.
		secondApproverTurnedOff(before, after),
		addsSSOExceptions(before.SSOExceptions, after.SSOExceptions),
		stepup.Looser(before.EffectiveStepUp(), after.EffectiveStepUp()):
		return audit.SeverityHigh
	default:
		return audit.SeverityMedium
	}
}

// secondApproverTurnedOff reports a save that turns the high-risk second
// person off: at once, or scheduled.
func secondApproverTurnedOff(before, after tenantdom.SecuritySettings) bool {
	if !before.HighRiskSecondApprover {
		return false
	}
	return !after.HighRiskSecondApprover ||
		(before.HighRiskSecondApproverOffAt == nil && after.HighRiskSecondApproverOffAt != nil)
}

// personalPolicyRank orders the personal-account policies from the least
// (0) to the most strict.
func personalPolicyRank(p tenantdom.PersonalAccountsPolicy) int {
	switch p.Effective() {
	case tenantdom.PersonalAccountsBlocked:
		return 2
	case tenantdom.PersonalAccountsAllowedWithMFA:
		return 1
	default:
		return 0
	}
}

// addsSSOExceptions reports whether after names a member that before did not.
func addsSSOExceptions(before, after []tenantdom.SSOException) bool {
	for _, a := range after {
		found := false
		for _, b := range before {
			if a.UserID == b.UserID {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return false
}

// loosenedSummary lists, in words, what a security change loosened, for the
// notice sent to the administrators.
func loosenedSummary(before, after tenantdom.SecuritySettings) string {
	signIn, sensorJobs := loosenedParts(before, after)
	texts := make([]string, 0, len(signIn)+len(sensorJobs))
	for _, p := range append(signIn, sensorJobs...) {
		texts = append(texts, p.text)
	}
	return strings.Join(texts, "; ")
}

// loosenedPart is one weakening change: its English words and its message
// code (settings.security.change.<code>).
type loosenedPart struct{ code, text string }

// loosenedParts splits the weakening changes into the sign-in ones
// (Authentication page) and the sensor scan-job ones (Sensor job safety page),
// so the notice names and links the page where each can be undone.
func loosenedParts(before, after tenantdom.SecuritySettings) (signIn, sensorJobs []loosenedPart) {
	add := func(dst *[]loosenedPart, cond bool, code, text string) {
		if cond {
			*dst = append(*dst, loosenedPart{code: code, text: text})
		}
	}
	add(&signIn, before.MFARequired && !after.MFARequired, "mfa_off", "two-factor no longer required")
	add(&signIn, before.MFARequiredForAdmins && !after.MFARequiredForAdmins && !after.MFARequired, "mfa_admins_off", "two-factor no longer required for administrators")
	add(&signIn, before.SSOEnforced && !after.SSOEnforced, "sso_off", "single sign-on no longer enforced")
	add(&signIn, len(before.IPWhitelist) > 0 && len(after.IPWhitelist) == 0, "ip_emptied", "IP allowlist emptied")
	add(&signIn, len(before.IPWhitelist) > 0 && len(after.IPWhitelist) > 0 && widensNetworks(before.IPWhitelist, after.IPWhitelist), "ip_widened", "IP allowlist widened")
	add(&signIn, len(before.AllowedDomains) > 0 && (len(after.AllowedDomains) == 0 || addsEntries(before.AllowedDomains, after.AllowedDomains)), "domains_widened", "allowed email domains widened")
	add(&signIn, before.EmailVerificationMode != tenantdom.EmailVerificationNever && after.EmailVerificationMode == tenantdom.EmailVerificationNever, "email_verification_off", "email verification turned off")
	add(&signIn, personalPolicyRank(after.PersonalAccounts) < personalPolicyRank(before.PersonalAccounts), "personal_relaxed", "personal accounts policy relaxed")
	add(&signIn, before.JITRequiresApproval && !after.JITRequiresApproval, "jit_approval_off", "approval of new single sign-on members turned off")
	add(&signIn, before.SSORequireMFAEvidence && !after.SSORequireMFAEvidence, "sso_mfa_evidence_off", "identity provider no longer has to prove two-factor")
	add(&signIn, addsSSOExceptions(before.SSOExceptions, after.SSOExceptions), "sso_exception_added", "single sign-on exception added")
	add(&signIn, before.EffectiveInvitees() != tenantdom.InviteesAny && after.EffectiveInvitees() == tenantdom.InviteesAny, "anyone_invited", "anyone may be invited")
	add(&signIn, before.ExternalAccessEndRequired && !after.ExternalAccessEndRequired, "external_end_optional", "end date no longer required for external access")
	add(&signIn, stepup.Looser(before.EffectiveStepUp(), after.EffectiveStepUp()), "stepup_looser", "re-verification asked less often")
	add(&signIn, secondApproverTurnedOff(before, after), "second_approver_off", "high-risk automations and AI knowledge will not need a second person after 24 hours")
	add(&sensorJobs, !before.AllowSensorInteractsh && after.AllowSensorInteractsh, "interactsh", "sensor out-of-band interaction allowed")
	add(&sensorJobs, !before.AllowSensorCustomTemplates && after.AllowSensorCustomTemplates, "custom_templates", "sensor custom templates allowed")
	add(&sensorJobs, before.RequireSensorLocalPolicyForPrivateTargets && !after.RequireSensorLocalPolicyForPrivateTargets, "local_policy_off", "sensor local policy no longer required for private targets")
	add(&sensorJobs, before.ForbidToolInsecureTLS && !after.ForbidToolInsecureTLS, "insecure_tls", "insecure TLS allowed for tools")
	return signIn, sensorJobs
}

// loosenedNotice is the title and page of the notice for a weakening change:
// the sensor scan-job page when only sensor-job settings were weakened,
// otherwise the sign-in page.
func loosenedNotice(before, after tenantdom.SecuritySettings) (title, url string) {
	signIn, sensorJobs := loosenedParts(before, after)
	if len(signIn) == 0 && len(sensorJobs) > 0 {
		return "Sensor job safety was loosened", "/settings/scanning/sensor-safety"
	}
	return "Sign-in security was loosened", weblink.SignIn
}

// loosenedMessage is the language-neutral form of the notice for a weakening
// change: settings.sign_in_loosened or settings.sensor_jobs_loosened, with
// the actor and the list of what changed (the _plain code when nothing is
// listed).
func loosenedMessage(before, after tenantdom.SecuritySettings, who any) *notificationdom.Message {
	signIn, sensorJobs := loosenedParts(before, after)
	code := "settings.sign_in_loosened"
	if len(signIn) == 0 && len(sensorJobs) > 0 {
		code = "settings.sensor_jobs_loosened"
	}
	items := make([]*notificationdom.Message, 0, len(signIn)+len(sensorJobs))
	for _, p := range append(signIn, sensorJobs...) {
		items = append(items, notificationdom.Msg("settings.security.change."+p.code))
	}
	if len(items) == 0 {
		return notificationdom.Msg(code+"_plain", paramWho, who)
	}
	return notificationdom.Msg(code, paramWho, who, "what", notificationdom.Lines("settings.security.changes", items))
}

// addsEntries reports whether after contains a value that before does not.
func addsEntries(before, after []string) bool {
	for _, v := range after {
		if !slices.Contains(before, v) {
			return true
		}
	}
	return false
}

// widensNetworks reports whether after allows an address that before did not:
// some entry of after (an IP or CIDR) is not inside any entry of before.
// Entries that do not parse are compared as text.
func widensNetworks(before, after []string) bool {
	for _, a := range after {
		an := parseNetwork(a)
		covered := false
		for _, b := range before {
			if a == b {
				covered = true
				break
			}
			if bn := parseNetwork(b); an != nil && bn != nil && networkContains(bn, an) {
				covered = true
				break
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

func parseNetwork(v string) *net.IPNet {
	if _, n, err := net.ParseCIDR(v); err == nil {
		return n
	}
	ip := net.ParseIP(v)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

func networkContains(outer, inner *net.IPNet) bool {
	ob, obits := outer.Mask.Size()
	ib, ibits := inner.Mask.Size()
	return obits == ibits && ob <= ib && outer.Contains(inner.IP)
}

// profileAuditView is the organization profile as recorded in audit diffs.
type profileAuditView struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
	LogoURL     string `json:"logo_url"`
}

func profileOf(t *tenantdom.Tenant) profileAuditView {
	return profileAuditView{Name: t.Name(), Slug: t.Slug(), Description: t.Description(), LogoURL: t.LogoURL()}
}

// notifySecurityLoosened tells the organization's owners and administrators,
// in-app, when a security-settings change was graded High or Critical, so a
// loosened sign-in policy is never silent. Best effort: the change is saved
// and audited.
func (s *TenantService) notifySecurityLoosened(ctx context.Context, tenantID string, actx auditapp.AuditContext, before, after tenantdom.SecuritySettings) {
	// The key checking switch has its own notice (keyCheckChanged).
	before.CheckLeakedKeys = after.CheckLeakedKeys
	sev := securityChangeSeverity(before, after)
	if sev != audit.SeverityHigh && sev != audit.SeverityCritical {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	who, named := someAdministrator, ""
	if actx.ActorID != "" && s.userInfoProvider != nil {
		if uid, err := shared.IDFromString(actx.ActorID); err == nil {
			if name, err := s.userInfoProvider.GetUserNameByID(ctx, uid); err == nil && name != "" {
				who, named = name, name
			}
		}
	}
	title, url := loosenedNotice(before, after)
	body := who + " changed the organization's security settings."
	if what := loosenedSummary(before, after); what != "" {
		body = fmt.Sprintf("%s changed the organization's security settings: %s.", who, what)
	}
	s.notifyAdminsAboutMsg(ctx, tid, adminNotice{
		Type: notificationdom.TypeSystemAlert, ResourceType: resourceTenantSettings, URL: url,
	}, loosenedMessage(before, after, actorParam(named)), title, body, notificationdom.SeverityHigh)
}

// auditStepUpPolicy records a change of the re-verification policy with the
// rule of every tier before and after; asking less often is audited high
// (the owners and administrators are also told, notifySecurityLoosened).
func (s *TenantService) auditStepUpPolicy(ctx context.Context, actx auditapp.AuditContext, before, after stepup.Policy) {
	if before == after {
		return
	}
	severity := audit.SeverityMedium
	if stepup.Looser(before, after) {
		severity = audit.SeverityHigh
	}
	event := auditapp.NewSuccessEvent(audit.ActionTenantStepUpPolicyChanged, audit.ResourceTypeTenant, actx.TenantID).
		WithSeverity(severity).
		WithMessage("Re-verification policy changed").
		WithMetadata("before", before).
		WithMetadata("after", after)
	s.logAudit(ctx, actx, event)
}

// HighRiskSecondApprover reports whether the organization asks a second
// person to approve high-risk automation versions and AI knowledge
// (SecuritySettings.HighRiskSecondApprover, off by default). An organization
// or security section that cannot be read asks for one (fail closed).
func (s *TenantService) HighRiskSecondApprover(ctx context.Context, tenantID shared.ID) bool {
	t, err := s.repo.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		return true
	}
	security, err := t.SecuritySettingsStrict()
	if err != nil {
		return true
	}
	return security.HighRiskSecondApproverAt(time.Now())
}
