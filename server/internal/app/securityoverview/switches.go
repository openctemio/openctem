package securityoverview

// The tightening switches (research note 549, W14): every rule that blocks
// work by policy is off by default, and an organization that needs it
// tighter turns it on. This list is the one place that shows each switch,
// whether it is tightened, who last changed it and where to change it, so
// "turn it on when you need it" has one obvious place. Security floors
// (authentication, permissions, isolation, signatures) are not switches and
// are not listed.

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Switch ids. The web console keys its titles and explanations on them.
const (
	SwitchFPLevel            = "findings.fp_level"
	SwitchAcceptLevel        = "findings.accept_level"
	SwitchClosingMode        = "findings.closing_mode"
	SwitchCriticalAutoClose  = "findings.critical_auto_close"
	SwitchProofToClose       = "findings.proof_to_close"
	SwitchRetestAutoResolve  = "findings.retest_closes"
	SwitchVulnMatching       = "findings.vuln_matching"
	SwitchLeakedKeyCheck     = "findings.leaked_key_check"
	SwitchScanApproval       = "scanning.scan_approval"
	SwitchReviewBeforeInv    = "scanning.review_before_inventory"
	SwitchCIScopeProof       = "scanning.ci_scope_requires_proof"
	SwitchCustomTemplates    = "sensors.custom_templates"
	SwitchLocalPolicyPrivate = "sensors.local_policy_for_private_targets"
	SwitchResultsQuarantine  = "sensors.results_quarantine"
	SwitchMCPScopes          = "access.mcp_scopes"
	SwitchAPIKeyLifetime     = "access.api_key_lifetime"
	SwitchJoinApproval       = "access.sso_join_approval"
	SwitchExternalAccessEnd  = "access.external_access_end"
	SwitchStepUpSensitive    = "access.step_up_sensitive"
	SwitchSecondApprover     = "access.high_risk_second_approver"
)

// Console pages that hold more than one switch.
const (
	linkApprovals        = "/settings/approvals"
	linkFindingLifecycle = "/settings/finding-lifecycle"
	linkSignIn           = "/settings/sign-in"
)

// SwitchSourcePlatform marks a value the platform administrator sets.
const SwitchSourcePlatform = "platform"

// Switch groups, in display order.
const (
	SwitchGroupFindings = "findings"
	SwitchGroupScanning = "scanning"
	SwitchGroupSensors  = "sensors"
	SwitchGroupAccess   = "access"
)

// Switch is one tightening switch: the value in force, whether it is tighter
// than the default, and the last change of the setting it lives in.
type Switch struct {
	ID    string `json:"id"`
	Group string `json:"group"`
	// State is the value in force ("off", "on", a level or a mode).
	State string `json:"state"`
	// Tightened: the organization asks for more than the default.
	Tightened bool `json:"tightened"`
	// Source is "platform" when the platform administrator sets the value in
	// force, so the organization cannot change it here. Empty: the
	// organization's own setting or the default.
	Source string `json:"source,omitempty"`
	// ChangedBy and ChangedAt are the last audited change of the setting
	// the switch lives in (empty: never changed, the default applies).
	ChangedBy string     `json:"changed_by,omitempty"`
	ChangedAt *time.Time `json:"changed_at,omitempty"`
	Link      string     `json:"link"`
}

// LastChange is the last audited change of one setting.
type LastChange struct {
	Actor string
	At    time.Time
}

// ChangeReader reads the last audited change of each action of a tenant.
// Tenant-scoped.
type ChangeReader interface {
	LastChanges(ctx context.Context, tenantID shared.ID, actions []string) (map[string]LastChange, error)
}

// ResultPolicyReader reads the tenant's policy for sensor results without a
// command: whether one is stored and its mode.
type ResultPolicyReader interface {
	ResultPolicyMode(ctx context.Context, tenantID shared.ID) (stored bool, mode string, err error)
}

// ScanModeReader reads the scan approval mode in force: the organization's
// choice under the platform's policy, and which of the two decided.
type ScanModeReader interface {
	EffectiveMode(ctx context.Context, tenantID shared.ID) (scangov.Mode, string, scangov.PlatformPolicy, error)
}

// ScanMode is the scan approval mode in force and who set it
// (scangov.SourcePlatform or scangov.SourceOrganization).
type ScanMode struct {
	Mode   scangov.Mode
	Source string
}

// switchSpec is one switch: how to read it from the settings and which
// audit action records a change of its setting.
type switchSpec struct {
	id, group, action, link string
	read                    func(s tenant.Settings, now time.Time) (state string, tightened bool)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

var switchSpecs = []switchSpec{
	{SwitchFPLevel, SwitchGroupFindings, string(audit.ActionFindingApprovalSettingsChanged), linkApprovals,
		func(s tenant.Settings, now time.Time) (string, bool) {
			l := s.FindingApprovals.EffectiveFPApproval(now)
			return l, l != approvalpolicy.FPLevelOff
		}},
	{SwitchAcceptLevel, SwitchGroupFindings, string(audit.ActionFindingApprovalSettingsChanged), linkApprovals,
		func(s tenant.Settings, now time.Time) (string, bool) {
			l := s.FindingApprovals.EffectiveAcceptApproval(now)
			return l, l != approvalpolicy.FPLevelOff
		}},
	{SwitchClosingMode, SwitchGroupFindings, string(audit.ActionTenantClosureUpdated), linkFindingLifecycle,
		func(s tenant.Settings, now time.Time) (string, bool) {
			m := s.Closure.EffectiveAt(now).EffectiveMode()
			return string(m), m != tenant.ClosingModeAuto
		}},
	{SwitchCriticalAutoClose, SwitchGroupFindings, string(audit.ActionTenantClosureUpdated), linkFindingLifecycle,
		// Off is the safer side and the default: listed, never "tightened".
		func(s tenant.Settings, now time.Time) (string, bool) {
			return onOff(s.Closure.EffectiveAt(now).CriticalAutoClose), false
		}},
	{SwitchProofToClose, SwitchGroupFindings, string(audit.ActionTenantClosureUpdated), linkFindingLifecycle,
		func(s tenant.Settings, now time.Time) (string, bool) {
			p := s.Closure.EffectiveAt(now).EffectiveProofToClose()
			return string(p), p != tenant.ProofNone
		}},
	{SwitchRetestAutoResolve, SwitchGroupFindings, string(audit.ActionTenantRetestUpdated), linkFindingLifecycle,
		func(s tenant.Settings, _ time.Time) (string, bool) {
			on := s.Retest.EffectiveAutoResolve()
			return onOff(on), !on
		}},
	{SwitchVulnMatching, SwitchGroupFindings, string(audit.ActionTenantVulnMatchingUpdated), "/settings/vulnerability-matching",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			return onOff(s.VulnMatching.Enabled), !s.VulnMatching.Enabled
		}},
	// Off by default; "on" is what the organization asked for beyond it.
	{SwitchLeakedKeyCheck, SwitchGroupFindings, string(audit.ActionTenantKeyCheckChanged), "/settings/leaked-credentials",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			return onOff(s.Security.CheckLeakedKeys), s.Security.CheckLeakedKeys
		}},
	{SwitchScanApproval, SwitchGroupScanning, string(audit.ActionScanGovernanceModeChanged), "/settings/scanning/scan-approval",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			m := s.ScanGovernance.Mode
			if m == "" {
				m = scangov.ModeOff
			}
			return string(m), m != scangov.ModeOff
		}},
	{SwitchReviewBeforeInv, SwitchGroupScanning, string(audit.ActionScopeSettingsUpdated), "/settings/scope",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			return onOff(s.Scope.ReviewBeforeInventory), s.Scope.ReviewBeforeInventory
		}},
	{SwitchCIScopeProof, SwitchGroupScanning, string(audit.ActionScopeSettingsUpdated), "/settings/scope",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			return onOff(s.Scope.CIScopeRequiresProof), s.Scope.CIScopeRequiresProof
		}},
	{SwitchCustomTemplates, SwitchGroupSensors, string(audit.ActionSensorOptInChanged), "/settings/scanning/sensor-safety#opt-ins",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			on := s.Security.AllowSensorCustomTemplates
			return onOff(on), !on
		}},
	{SwitchLocalPolicyPrivate, SwitchGroupSensors, string(audit.ActionTenantSettingsUpdated), "/settings/scanning/sensor-safety#private-targets",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			on := s.Security.RequireSensorLocalPolicyForPrivateTargets
			return onOff(on), on
		}},
	{SwitchMCPScopes, SwitchGroupAccess, string(audit.ActionMCPSettingsUpdated), "/settings/mcp",
		// An empty list grants every scope (each write still confirmed by
		// the person); a list narrows it.
		func(s tenant.Settings, _ time.Time) (string, bool) {
			if len(s.MCP.Scopes) == 0 {
				return "all", false
			}
			return "limited", true
		}},
	{SwitchAPIKeyLifetime, SwitchGroupAccess, string(audit.ActionTenantAPIKeyPolicyUpdated), "/settings/api-keys",
		func(s tenant.Settings, _ time.Time) (string, bool) {
			d := s.APIKeys.EffectiveMaxLifetimeDays()
			return itoa(d), d < tenant.DefaultAPIKeyMaxLifetimeDays
		}},
	{SwitchJoinApproval, SwitchGroupAccess, string(audit.ActionTenantSettingsUpdated), linkSignIn,
		func(s tenant.Settings, _ time.Time) (string, bool) {
			return onOff(s.Security.JITRequiresApproval), s.Security.JITRequiresApproval
		}},
	{SwitchExternalAccessEnd, SwitchGroupAccess, string(audit.ActionTenantSettingsUpdated), linkSignIn,
		func(s tenant.Settings, _ time.Time) (string, bool) {
			return onOff(s.Security.ExternalAccessEndRequired), s.Security.ExternalAccessEndRequired
		}},
	{SwitchSecondApprover, SwitchGroupAccess, string(audit.ActionTenantSettingsUpdated), linkApprovals,
		func(s tenant.Settings, now time.Time) (string, bool) {
			on := s.Security.HighRiskSecondApproverAt(now)
			return onOff(on), on
		}},
	{SwitchStepUpSensitive, SwitchGroupAccess, string(audit.ActionTenantStepUpPolicyChanged), linkSignIn,
		func(s tenant.Settings, _ time.Time) (string, bool) {
			m := s.Security.EffectiveStepUp().Rule(stepup.TierSensitive).Mode
			return string(m), m != stepup.ModeOff
		}},
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// keyCheckListed lists the leaked key check among the switches. Off until a
// scan can check a key: a switch that changes nothing is not offered.
var keyCheckListed = false

// Switches lists the tightening switches of an organization from its
// settings, its result policy (stored, mode; resultMode "" when unknown) and
// the last audited change of each setting (nil: none known). scan is the scan
// approval mode in force (nil: no platform policy, the setting decides). Pure.
func Switches(s tenant.Settings, scan *ScanMode, resultStored bool, resultMode string, changes map[string]LastChange, now time.Time) []Switch {
	out := make([]Switch, 0, len(switchSpecs)+1)
	withChange := func(sw Switch, action string) Switch {
		if c, ok := changes[action]; ok {
			at := c.At
			sw.ChangedBy, sw.ChangedAt = c.Actor, &at
		}
		return sw
	}
	for _, sp := range switchSpecs {
		if sp.id == SwitchLeakedKeyCheck && !keyCheckListed {
			continue
		}
		state, tight := sp.read(s, now)
		sw := Switch{ID: sp.id, Group: sp.group, State: state, Tightened: tight, Link: sp.link}
		if sp.id == SwitchScanApproval && scan != nil {
			m := scan.Mode.Normalized()
			sw.State, sw.Tightened = string(m), m != scangov.ModeOff
			if scan.Source == scangov.SourcePlatform {
				// Not the organization's own change: naming who last edited
				// its setting would credit them with the platform's value.
				sw.Source = SwitchSourcePlatform
				out = append(out, sw)
				continue
			}
		}
		out = append(out, withChange(sw, sp.action))
	}
	if resultMode != "" {
		// Without a stored policy the organization's own trusted sensors'
		// reports are applied and every other sensor's held; a stored
		// "quarantine" holds every report.
		state, tight := "default", false
		if resultStored {
			state, tight = resultMode, resultMode == "quarantine"
		}
		out = append(out, withChange(Switch{ID: SwitchResultsQuarantine, Group: SwitchGroupSensors, State: state, Tightened: tight,
			Link: "/sensors"}, string(audit.ActionSensorResultPolicyUpdated)))
	}
	return out
}

// switchActions are the audit actions the switches read, distinct.
func switchActions() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, sp := range switchSpecs {
		if !seen[sp.action] {
			seen[sp.action] = true
			out = append(out, sp.action)
		}
	}
	if a := string(audit.ActionSensorResultPolicyUpdated); !seen[a] {
		out = append(out, a)
	}
	return out
}
