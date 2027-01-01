package tenant

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // isValidTimezone must not depend on the host zone database

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/licensepolicy"
	"github.com/openctemio/openctem/server/pkg/domain/scanident"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
)

// =============================================================================
// Tenant Settings - Typed settings for tenant configuration
// =============================================================================

// Settings represents the typed settings for a tenant.
type Settings struct {
	General        GeneralSettings        `json:"general"`
	Security       SecuritySettings       `json:"security"`
	Branding       BrandingSettings       `json:"branding"`
	Branch         BranchSettings         `json:"branch"`
	RiskScoring    RiskScoringSettings    `json:"risk_scoring"`
	Pentest        PentestSettings        `json:"pentest"`
	AssetIdentity  AssetIdentitySettings  `json:"asset_identity"`
	AssetLifecycle AssetLifecycleSettings `json:"asset_lifecycle"`
	Retest         RetestSettings         `json:"retest"`
	// SecondPerson are the second person switches stored in their own section
	// (second_person.go).
	SecondPerson SecondPersonSettings `json:"second_person,omitzero"`
	// Closure is the closing policy (closure_settings.go).
	Closure ClosureSettings `json:"closure,omitempty"`
	// BranchState is how a finding's per-branch state is shown
	// (branch_state_settings.go).
	BranchState BranchStateSettings `json:"branch_state,omitempty"`
	// Evidence is finding evidence retention (docs/architecture/finding-evidence.md).
	Evidence EvidenceSettings `json:"evidence,omitempty"`
	// EASM is attack-surface monitoring (research/22 P0-11).
	EASM EASMSettings `json:"easm,omitempty"`
	// Scope is the organization's scope knobs (RFC-054 §6.3).
	Scope ScopeSettings `json:"scope,omitempty"`
	// MCP is the policy for AI applications on the MCP server (RFC-062 §8).
	MCP MCPSettings `json:"mcp,omitempty"`
	// VulnMatching is the policy of inventory vulnerability matching (RFC-066 §9).
	VulnMatching VulnMatchingSettings `json:"vuln_matching,omitempty"`
	// LicensePolicy is the organization's license policy (RFC-070 §9).
	LicensePolicy licensepolicy.Policy `json:"license_policy,omitempty"`
	// AssetReconciliation is which source decides an asset attribute (RFC-069).
	AssetReconciliation AssetReconciliationSettings `json:"asset_reconciliation,omitempty"`
	// ScanGovernance is scan approval governance (RFC-073).
	ScanGovernance ScanGovernanceSettings `json:"scan_governance,omitempty"`
	// Cycles is the CTEM cycle policy.
	Cycles CycleSettings `json:"cycles,omitempty"`
	// FindingCorrelation switches cross-rule finding correlation
	// (research/134 section 12). Both tiers are on unless turned off.
	FindingCorrelation FindingCorrelationSettings `json:"finding_correlation,omitempty"`
	// SharedSensors is the owner's shared sensor opt-out (RFC-100 §5).
	SharedSensors SharedSensorsSettings `json:"shared_sensors,omitempty"`
	// FindingApprovals governs finding false-positive and accepted-risk
	// decisions.
	FindingApprovals FindingApprovalSettings `json:"finding_approvals,omitempty"`
	// Dashboards are the dashboard defaults (docs/architecture/dashboards.md).
	Dashboards DashboardSettings `json:"dashboards,omitempty"`
	// EmergingThreats is the emerging-threat alert policy (RFC-117).
	EmergingThreats EmergingThreatSettings `json:"emerging_threats,omitempty"`
	// FindingViews are the findings work-view defaults.
	FindingViews FindingViewSettings `json:"finding_views,omitempty"`
	// APIKeys is the API key policy (maximum lifetime of a new key).
	APIKeys APIKeySettings `json:"api_keys,omitempty"`
	// Credentials is the leaked-credential policy (whether secret values are kept).
	Credentials CredentialSettings `json:"credentials,omitempty"`
	// OwnerConfirmation is the periodic "do you still own this" question to
	// the owners of key assets (docs/architecture/owner-confirmation.md).
	OwnerConfirmation OwnerConfirmationSettings `json:"owner_confirmation,omitempty"`
}

// FindingCorrelationSettings are the per-organization kill switches of
// cross-rule finding correlation.
type FindingCorrelationSettings struct {
	// AutoDisabled stops automatic correlation (no finding becomes a
	// correlated duplicate; existing ones are released on the next scan).
	AutoDisabled bool `json:"auto_disabled,omitempty"`
	// SuggestionsDisabled stops "possibly related" suggestions.
	SuggestionsDisabled bool `json:"suggestions_disabled,omitempty"`
}

// AssetIdentitySettings controls asset dedup behavior per tenant.
// RFC-001: Asset Identity Resolution & Deduplication.
type AssetIdentitySettings struct {
	// StaleAssetDays is the IP trust window: an IP match with an existing asset
	// counts only when that asset was seen within this many days. Outside it,
	// an incoming asset with a different name is not merged or renamed. This
	// prevents false merges due to IP reuse (DHCP).
	// 0 = use system default (7 days).
	StaleAssetDays int `json:"stale_asset_days,omitempty"`

	// MaxIPsPerAsset limits the number of IPs stored per asset.
	// Assets with more IPs than this skip IP correlation (prevents DoS).
	// 0 = use system default (20).
	MaxIPsPerAsset int `json:"max_ips_per_asset,omitempty"`
}

// EffectiveStaleAssetDays returns the stale threshold, falling back to system default.
func (s AssetIdentitySettings) EffectiveStaleAssetDays(systemDefault int) int {
	if s.StaleAssetDays > 0 {
		return s.StaleAssetDays
	}
	return systemDefault
}

// EffectiveMaxIPsPerAsset returns the max IPs limit, falling back to system default.
func (s AssetIdentitySettings) EffectiveMaxIPsPerAsset(systemDefault int) int {
	if s.MaxIPsPerAsset > 0 {
		return s.MaxIPsPerAsset
	}
	return systemDefault
}

// BranchSettings contains branch naming convention configuration.
// When TypeRules is nil or empty, system defaults are used.
type BranchSettings struct {
	// TypeRules defines custom prefix/exact-match rules for branch type detection.
	// Rules are ordered; first match wins. If no rule matches, falls through
	// to system defaults (feature/, release/, hotfix/, main, master, etc.).
	TypeRules branch.BranchTypeRules `json:"type_rules,omitempty"`
}

// PentestSettings holds pentest-related configuration per tenant.
//
// A nil list means "never configured" (clients show their built-in
// defaults); an empty, non-nil list means the organization cleared it on
// purpose. The fields therefore have no omitempty: with it, a cleared list was
// dropped on save and came back as the defaults on the next read.
type PentestSettings struct {
	// CampaignTypes is the list of target types a campaign picks from (a
	// campaign may test several).
	CampaignTypes []ConfigOption `json:"campaign_types"`
	Methodologies []ConfigOption `json:"methodologies"`
	// RequireAuthorizationBeforeStart: a campaign cannot start testing until
	// its signed authorization letter is linked. Off by default.
	RequireAuthorizationBeforeStart bool `json:"require_authorization_before_start"`
	// TicketMaxTLP is the most restrictive TLP level of a campaign whose
	// findings may be sent to a tracker (Jira, GitHub Issues) from the
	// campaign; "" means amber. TLP:RED is never sent, so "red" is refused
	// here (docs/architecture/ticketing-integration.md, "Outbound gate").
	TicketMaxTLP string `json:"ticket_max_tlp,omitempty"`
}

// TicketMaxTLPValues are the accepted tracker TLP limits ("" = amber).
var TicketMaxTLPValues = []string{"clear", "green", "amber", "amber_strict"}

// ConfigOption represents a configurable option with value and label.
type ConfigOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Validate validates pentest settings.
func (s *PentestSettings) Validate() error {
	seen := make(map[string]bool, len(s.CampaignTypes))
	for _, ct := range s.CampaignTypes {
		if ct.Value == "" {
			return fmt.Errorf("%w: campaign type value cannot be empty", shared.ErrValidation)
		}
		if ct.Label == "" {
			return fmt.Errorf("%w: campaign type label cannot be empty", shared.ErrValidation)
		}
		if seen[ct.Value] {
			return fmt.Errorf("%w: duplicate campaign type value: %s", shared.ErrValidation, ct.Value)
		}
		seen[ct.Value] = true
	}

	seen = make(map[string]bool, len(s.Methodologies))
	for _, m := range s.Methodologies {
		if m.Value == "" {
			return fmt.Errorf("%w: methodology value cannot be empty", shared.ErrValidation)
		}
		if m.Label == "" {
			return fmt.Errorf("%w: methodology label cannot be empty", shared.ErrValidation)
		}
		if seen[m.Value] {
			return fmt.Errorf("%w: duplicate methodology value: %s", shared.ErrValidation, m.Value)
		}
		seen[m.Value] = true
	}

	if s.TicketMaxTLP != "" && !slices.Contains(TicketMaxTLPValues, s.TicketMaxTLP) {
		return fmt.Errorf("%w: ticket_max_tlp must be one of clear, green, amber, amber_strict (TLP:RED is never sent to a tracker)", shared.ErrValidation)
	}

	return nil
}

// GeneralSettings contains general tenant configuration.
type GeneralSettings struct {
	Timezone string `json:"timezone"` // e.g., "Asia/Ho_Chi_Minh", "UTC"
	Language string `json:"language"` // e.g., "en", "vi"
	Industry string `json:"industry"` // e.g., "technology", "finance", "healthcare"
	Website  string `json:"website"`  // Company website URL
	// LanguageChosen says that somebody set Language. The stored default "en"
	// without it is not a choice. The server sets it; no request carries it.
	LanguageChosen bool `json:"language_chosen,omitempty"`
}

// Location is the organization's time zone, UTC when none is set or the stored
// name is unknown.
func (g GeneralSettings) Location() *time.Location {
	if isValidTimezone(g.Timezone) {
		if loc, err := time.LoadLocation(g.Timezone); err == nil {
			return loc
		}
	}
	return time.UTC
}

// SecuritySettings contains security-related configuration.
type SecuritySettings struct {
	// SSO itself is configured per organization by the platform administrator
	// (SAML / identity providers, RFC-022). The old sso_enabled / sso_provider /
	// sso_config_url flags were written here but never read by the login path,
	// so they were removed; stale keys in stored JSON are ignored.
	// SSOEnforced requires members of this tenant to authenticate via SSO — a
	// local password login is refused access to this tenant. The tenant OWNER is
	// the break-glass exception and can ALWAYS password-login, so enabling this
	// can never lock every administrator out. It may only be enabled when the
	// tenant has a usable SSO path (an active identity provider or the opted-in
	// env fallback); see TenantService.UpdateSecuritySettings. Enforcement itself
	// lives in AuthService.ExchangeToken / RefreshToken (the tenant-selection /
	// token-mint gate).
	SSOEnforced bool `json:"sso_enforced"`
	MFARequired bool `json:"mfa_required"` // Require MFA for all users
	// MFARequiredForAdmins requires two-factor authentication for owners and
	// administrators (the people who can change the organization). On for
	// every organization created after it shipped (NewTenant); organizations
	// created before keep their stored value (off) until an owner turns it
	// on. MFARequired, when on, covers everyone anyway.
	MFARequiredForAdmins bool `json:"mfa_required_for_admins,omitempty"`
	// SSORequireMFAEvidence ("SSO must prove MFA"): a sign-in through the
	// organization's own identity provider counts toward the two-factor
	// requirement only when the provider proved a second factor in the
	// signature-verified id_token (amr contains "mfa") or SAML assertion (a
	// multi-factor AuthnContextClassRef). It applies to members who must use
	// two-factor authentication (MFARequiredFor); without it, the own IdP's
	// sign-in is trusted to own the second factor. Changed by an owner with
	// step-up.
	SSORequireMFAEvidence bool `json:"sso_require_mfa_evidence,omitempty"`
	// A session_timeout_min key left in stored JSON is ignored: it was never
	// enforced (sessions follow the platform's refresh and session lifetimes).
	IPWhitelist    []string `json:"ip_whitelist"`    // Allowed IP addresses/CIDR ranges
	AllowedDomains []string `json:"allowed_domains"` // Allowed email domains for signup

	// Invitees says who may be invited (RFC-095 §4.1): any address (empty or
	// "any", the default), addresses on the organization's verified domains
	// ("verified_domains"), or those plus AllowedDomains ("allow_list"). An
	// organization that set AllowedDomains before this setting existed reads
	// as allow_list (InviteesPolicy.Effective).
	Invitees InviteesPolicy `json:"invitees,omitempty"`
	// ExternalAccessEndRequired requires an end of access, within
	// MaxExternalAccessDays (DefaultExternalAccessDays when none is given),
	// for people outside the organization that no organization manages.
	// Off by default: the inviter may still set one.
	ExternalAccessEndRequired bool `json:"external_access_end_required,omitempty"`

	// PersonalAccounts says whether members with a personal address may use
	// the organization (RFC-058): allowed (empty), allowed_with_mfa (the
	// default for new organizations) or blocked.
	PersonalAccounts PersonalAccountsPolicy `json:"personal_accounts,omitempty"`
	// SSOExceptions lets named members sign in without SSO (with a second
	// factor) while SSO is enforced, each with a reason and an end at most
	// MaxSSOExceptionDays away. Changed by an owner with step-up.
	SSOExceptions []SSOException `json:"sso_exceptions,omitempty"`
	// JITRequiresApproval holds everyone the organization's SSO admits for
	// the first time until an administrator approves them (RFC-058).
	// Changed by an owner with step-up.
	JITRequiresApproval bool `json:"jit_requires_approval,omitempty"`

	// A restricted_data_scope key left in stored JSON is ignored: members
	// without a scope row see nothing in every organization (owner decision
	// D2), there is no data-scope setting.

	// EmailVerificationMode controls whether new users must verify their email.
	//   "auto"   = (default) require verification IFF SMTP is configured (smart)
	//   "always" = always require verification (operator must configure SMTP)
	//   "never"  = never require verification (open registration; security risk)
	EmailVerificationMode EmailVerificationMode `json:"email_verification_mode,omitempty"`

	// RequireSensorLocalPolicyForPrivateTargets keeps jobs with private
	// targets (RFC 1918, ULA, link-local, CGNAT, private DNS suffixes) away
	// from sensors that report no enforced local policy (RFC-040 §5.7, owner
	// decision Q3 (a)): such sensors neither see nor can claim them, and the
	// jobs wait for a sensor whose network owner installed a policy. Off by
	// default: sensors without a policy work as before.
	RequireSensorLocalPolicyForPrivateTargets bool `json:"require_sensor_local_policy_for_private_targets,omitempty"`

	// AllowSensorInteractsh and AllowSensorCustomTemplates are the
	// organization's switches for out-of-band callbacks (interactsh) and
	// custom templates in sensor jobs (research/25 D3). Out-of-band
	// callbacks are off by default (target data would reach a third-party
	// server): the platform drops allow_interactsh from a scan that asks and
	// says so. Custom templates are on by default (owner decision
	// 2026-12-17, research note 549 OD-9: the organization's own content,
	// still signed and bound by the tier ceiling): new organizations start
	// with them on, and migration custom_templates_never_chosen turned them on
	// for older organizations that never turned them off (an audit row
	// sensor.opt_in_changed with to=false is a choice). Turning one on is an
	// owner action, audited at critical severity and alerted (D9).
	AllowSensorInteractsh      bool `json:"allow_sensor_interactsh,omitempty"`
	AllowSensorCustomTemplates bool `json:"allow_sensor_custom_templates,omitempty"`

	// CheckLeakedKeys lets a scan check whether a key found in source code
	// still works, by asking the key's issuer from the sensor. Off until the
	// organization's owner turns it on; the server can forbid it but not
	// turn it on.
	CheckLeakedKeys bool `json:"check_leaked_keys,omitempty"`

	// ToolHTTPUserAgent and ForbidToolInsecureTLS are the organization's
	// layer of the tools' HTTP settings (api RFC-060 §4.1): a User-Agent its
	// sensors' tools send unless a sensor's local policy forces one, and a
	// refusal of tools that skip TLS verification toward targets. Sent with
	// every scan job; they only narrow (a sensor's local policy decides
	// first).
	ToolHTTPUserAgent     string `json:"tool_http_user_agent,omitempty"`
	ForbidToolInsecureTLS bool   `json:"forbid_tool_insecure_tls,omitempty"`
	// HighRiskSecondApprover: a high-risk automation version, and an AI
	// knowledge source or document version, go live only once a second
	// person approves them. Off by default (owner decision 2026-12-17,
	// research note 549 OD-7): the publisher's re-verification and the audit
	// record stand alone. The prompt-injection quarantine and the secret
	// refusal of AI knowledge apply either way.
	HighRiskSecondApprover bool `json:"high_risk_second_approver,omitempty"`
	// HighRiskSecondApproverOffAt: turned off less than SecondPersonOffDelay
	// ago; the second person stays required until then.
	HighRiskSecondApproverOffAt *time.Time `json:"high_risk_second_approver_off_at,omitempty"`
	// ToolHTTPHeaders are the organization's scan identification headers:
	// free names and values its sensors' tools send to targets, merged with
	// the platform's layer (docs/architecture/scan-identification.md).
	ToolHTTPHeaders []scanident.Header `json:"tool_http_headers,omitempty"`
	// ToolHTTPUserAgents is a User-Agent rotation list (instead of
	// ToolHTTPUserAgent): each target host of a run gets one value of it.
	ToolHTTPUserAgents []string `json:"tool_http_user_agents,omitempty"`
	// ToolHTTPQuery is the identification query parameter added to every
	// request URL of the organization's scans.
	ToolHTTPQuery *scanident.Query `json:"tool_http_query,omitempty"`
	// ToolHTTPIdentificationRequired: every request of the organization's
	// scans must carry a header or the query parameter; a tool that cannot
	// is skipped with a reason. It cannot clear a platform requirement.
	ToolHTTPIdentificationRequired bool `json:"tool_http_identification_required,omitempty"`

	// StepUp is the organization's re-verification policy: how often a
	// person confirms their identity again before critical, sensitive and
	// routine actions (pkg/domain/stepup). Nil (an organization that never
	// saved one) is stepup.LegacyPolicy (the critical core only); read it
	// with EffectiveStepUp.
	// Changed by an owner with step-up, audited.
	StepUp *stepup.Policy `json:"step_up,omitempty"`
}

// ToolHTTPPolicy is the organization's tool HTTP layer for sensor jobs.
func (s *SecuritySettings) ToolHTTPPolicy() sensorHTTPPolicy {
	p := sensorHTTPPolicy{UserAgent: s.ToolHTTPUserAgent, UserAgents: s.ToolHTTPUserAgents, Headers: s.ToolHTTPHeaders,
		Query: s.ToolHTTPQuery, IdentificationRequired: s.ToolHTTPIdentificationRequired}
	if s.ForbidToolInsecureTLS {
		f := false
		p.AllowInsecureTLS = &f
	}
	return p
}

// sensorHTTPPolicy mirrors sensor.ToolHTTPPolicy (the tenant domain does not
// import the sensor domain); the tenant service converts it.
type sensorHTTPPolicy struct {
	UserAgent              string
	UserAgents             []string
	AllowInsecureTLS       *bool
	Headers                []scanident.Header
	Query                  *scanident.Query
	IdentificationRequired bool
}

// MFARequiredFor reports whether a member with this role must use two-factor
// authentication in the organization.
func (s SecuritySettings) MFARequiredFor(role string) bool {
	if s.MFARequired {
		return true
	}
	if !s.MFARequiredForAdmins {
		return false
	}
	switch Role(role) {
	case RoleOwner, RoleAdmin:
		return true
	}
	return false
}

// EmailVerificationMode controls per-tenant email verification behavior.
type EmailVerificationMode string

const (
	// EmailVerificationAuto requires verification only when SMTP is configured.
	// This is the default and prevents the chicken-and-egg problem where a new
	// deployment can't register users because no SMTP is set up yet.
	EmailVerificationAuto EmailVerificationMode = "auto"
	// EmailVerificationAlways forces verification regardless of SMTP availability.
	// If SMTP is not configured, registered users will be unable to verify and
	// thus unable to log in — operator must configure SMTP first.
	EmailVerificationAlways EmailVerificationMode = "always"
	// EmailVerificationNever is retired and no longer accepted on write.
	// Verification belongs to the account, so one organization cannot skip it
	// for the others the account belongs to; a stored "never" is read as auto.
	EmailVerificationNever EmailVerificationMode = "never"
)

// IsValid reports whether the mode is one of the allowed values.
func (m EmailVerificationMode) IsValid() bool {
	switch m {
	case EmailVerificationAuto, EmailVerificationAlways, EmailVerificationNever, "":
		return true
	}
	return false
}

// BrandingSettings contains branding configuration.
type BrandingSettings struct {
	PrimaryColor string `json:"primary_color"` // Hex color code, e.g., "#3B82F6"
	LogoDarkURL  string `json:"logo_dark_url"` // Logo for dark theme (URL)
	LogoData     string `json:"logo_data"`     // Logo as base64 data URL (max 150KB)
}

// =============================================================================
// Risk Scoring Settings
// =============================================================================

// Score composition modes control how the exposure multiplier is combined with
// the weighted raw score. These mirror the constants in pkg/domain/asset and are
// duplicated here to keep the tenant domain free of an asset import.
const (
	// ScoreCompositionMultiply is the historical behavior (final = raw × multiplier).
	// Default; kept byte-identical for risk-trend continuity.
	ScoreCompositionMultiply = "multiply"
	// ScoreCompositionAmplifyHeadroom de-saturates the top of the range by filling
	// remaining headroom rather than overflowing past 100 (opt-in).
	ScoreCompositionAmplifyHeadroom = "amplify_headroom"
	// ScoreCompositionLikelihoodImpact is the default model: risk = findings
	// score (severity tiers with diminishing returns, exploit signals count one
	// severity up) × exposure score% × criticality score% × (1 − compensating
	// control reduction). Weights, multipliers, finding impact and CTEM points
	// do not apply to it (docs/architecture/asset-risk-score.md).
	ScoreCompositionLikelihoodImpact = "likelihood_impact"
)

// RiskScoringSettings configures the risk scoring formula per tenant.
type RiskScoringSettings struct {
	Preset              string                   `json:"preset,omitempty"`
	Weights             ComponentWeights         `json:"weights"`
	ExposureScores      ExposureScoreConfig      `json:"exposure_scores"`
	ExposureMultipliers ExposureMultiplierConfig `json:"exposure_multipliers"`
	CriticalityScores   CriticalityScoreConfig   `json:"criticality_scores"`
	FindingImpact       FindingImpactConfig      `json:"finding_impact"`
	CTEMPoints          CTEMPointsConfig         `json:"ctem_points"`
	RiskLevels          RiskLevelConfig          `json:"risk_levels"`

	// ScoreCompositionMode selects how the exposure multiplier composes with the
	// weighted raw score: "multiply" (default) or "amplify_headroom". Empty / unset
	// resolves to "multiply" so pre-existing tenant settings are unchanged.
	ScoreCompositionMode string `json:"score_composition_mode,omitempty"`

	// FloorUnownedAtP2 opts the tenant into the CTEM "ownership unknown defaults to
	// P2 minimum" rule for finding priority: a finding on an asset with NO assigned
	// owner is never classified below P2 (an unowned finding cannot be safely
	// deprioritized). It is a strict FLOOR — it only ever raises a P3 to P2, never
	// lowers anything and never touches P0/P1/P2.
	//
	// Default false (opt-in): existing tenants see NO change, and tenants with poor
	// ownership hygiene early on aren't flooded with an inflated P2 backlog. Toggle
	// it via PATCH /settings/risk-scoring. When false the classifier does not even
	// look up owner presence, so there is zero behavior or cost change.
	FloorUnownedAtP2 bool `json:"floor_unowned_at_p2,omitempty"`
}

type ComponentWeights struct {
	Exposure    int `json:"exposure"`
	Criticality int `json:"criticality"`
	Findings    int `json:"findings"`
	CTEM        int `json:"ctem"`
}

type ExposureScoreConfig struct {
	Public     int `json:"public"`
	Restricted int `json:"restricted"`
	Private    int `json:"private"`
	Isolated   int `json:"isolated"`
	Unknown    int `json:"unknown"`
}

type ExposureMultiplierConfig struct {
	Public     float64 `json:"public"`
	Restricted float64 `json:"restricted"`
	Private    float64 `json:"private"`
	Isolated   float64 `json:"isolated"`
	Unknown    float64 `json:"unknown"`
}

type CriticalityScoreConfig struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	None     int `json:"none"`
}

type FindingImpactConfig struct {
	Mode             string               `json:"mode"`
	PerFindingPoints int                  `json:"per_finding_points"`
	FindingCap       int                  `json:"finding_cap"`
	SeverityWeights  SeverityWeightConfig `json:"severity_weights"`
}

type SeverityWeightConfig struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type CTEMPointsConfig struct {
	Enabled            bool `json:"enabled"`
	InternetAccessible int  `json:"internet_accessible"`
	PIIExposed         int  `json:"pii_exposed"`
	PHIExposed         int  `json:"phi_exposed"`
	HighRiskCompliance int  `json:"high_risk_compliance"`
	RestrictedData     int  `json:"restricted_data"`
}

type RiskLevelConfig struct {
	CriticalMin int `json:"critical_min"`
	HighMin     int `json:"high_min"`
	MediumMin   int `json:"medium_min"`
	LowMin      int `json:"low_min"`
}

// LegacyRiskScoringSettings returns settings that reproduce the exact current
// hardcoded risk scoring formula for backward compatibility.
func LegacyRiskScoringSettings() RiskScoringSettings {
	return RiskScoringSettings{
		Preset: "legacy",
		Weights: ComponentWeights{
			Exposure: 40, Criticality: 25, Findings: 35, CTEM: 0,
		},
		ExposureScores: ExposureScoreConfig{
			Public: 100, Restricted: 62, Private: 37, Isolated: 12, Unknown: 50,
		},
		ExposureMultipliers: ExposureMultiplierConfig{
			Public: 1.5, Restricted: 1.2, Private: 1.0, Isolated: 0.8, Unknown: 1.0,
		},
		CriticalityScores: CriticalityScoreConfig{
			Critical: 100, High: 72, Medium: 48, Low: 24, None: 0,
		},
		FindingImpact: FindingImpactConfig{
			Mode:             "count",
			PerFindingPoints: 14,
			FindingCap:       100,
			SeverityWeights: SeverityWeightConfig{
				Critical: 20, High: 10, Medium: 5, Low: 2, Info: 1,
			},
		},
		CTEMPoints: CTEMPointsConfig{Enabled: false},
		RiskLevels: RiskLevelConfig{
			CriticalMin: 80, HighMin: 60, MediumMin: 40, LowMin: 20,
		},
		ScoreCompositionMode: ScoreCompositionMultiply,
	}
}

// DefaultRiskScoringPreset returns the recommended settings, the default of
// every organization: the likelihood-impact model. ExposureScores and
// CriticalityScores are its factors (percent); "unknown" exposure and "not
// rated" criticality are deliberately not low. The weighted fields keep valid
// values so a switch to a weighted composition validates.
func DefaultRiskScoringPreset() RiskScoringSettings {
	s := weightedRiskScoringPreset()
	s.Preset = "default"
	s.ScoreCompositionMode = ScoreCompositionLikelihoodImpact
	s.ExposureScores = ExposureScoreConfig{Public: 100, Restricted: 90, Private: 75, Isolated: 50, Unknown: 90}
	s.CriticalityScores = CriticalityScoreConfig{Critical: 100, High: 90, Medium: 80, Low: 60, None: 80}
	return s
}

// weightedRiskScoringPreset is the weighted-sum base of the industry
// presets.
func weightedRiskScoringPreset() RiskScoringSettings {
	return RiskScoringSettings{
		Preset: "default",
		Weights: ComponentWeights{
			Exposure: 35, Criticality: 25, Findings: 30, CTEM: 10,
		},
		ExposureScores: ExposureScoreConfig{
			Public: 80, Restricted: 50, Private: 30, Isolated: 10, Unknown: 40,
		},
		ExposureMultipliers: ExposureMultiplierConfig{
			Public: 1.3, Restricted: 1.1, Private: 1.0, Isolated: 0.9, Unknown: 1.0,
		},
		CriticalityScores: CriticalityScoreConfig{
			Critical: 100, High: 75, Medium: 50, Low: 25, None: 0,
		},
		FindingImpact: FindingImpactConfig{
			Mode:             "severity_weighted",
			PerFindingPoints: 5,
			FindingCap:       100,
			SeverityWeights: SeverityWeightConfig{
				Critical: 20, High: 10, Medium: 5, Low: 2, Info: 1,
			},
		},
		CTEMPoints: CTEMPointsConfig{
			Enabled:            false,
			InternetAccessible: 30,
			PIIExposed:         20,
			PHIExposed:         25,
			HighRiskCompliance: 15,
			RestrictedData:     20,
		},
		RiskLevels: RiskLevelConfig{
			CriticalMin: 80, HighMin: 60, MediumMin: 40, LowMin: 20,
		},
		ScoreCompositionMode: ScoreCompositionMultiply,
	}
}

// AllRiskScoringPresets contains all available risk scoring presets.
var AllRiskScoringPresets = map[string]RiskScoringSettings{
	"legacy":     LegacyRiskScoringSettings(),
	"default":    DefaultRiskScoringPreset(),
	"banking":    bankingRiskScoringPreset(),
	"healthcare": healthcareRiskScoringPreset(),
	"ecommerce":  ecommerceRiskScoringPreset(),
	"government": governmentRiskScoringPreset(),
}

// RiskScoringPreset returns a preset by name.
func RiskScoringPreset(name string) (RiskScoringSettings, bool) {
	preset, ok := AllRiskScoringPresets[name]
	return preset, ok
}

func bankingRiskScoringPreset() RiskScoringSettings {
	base := weightedRiskScoringPreset()
	base.Preset = "banking"
	base.Weights = ComponentWeights{Exposure: 25, Criticality: 30, Findings: 25, CTEM: 20}
	base.CTEMPoints.Enabled = true
	base.CTEMPoints.PIIExposed = 30
	base.CTEMPoints.HighRiskCompliance = 25
	base.FindingImpact.SeverityWeights.Critical = 25
	return base
}

func healthcareRiskScoringPreset() RiskScoringSettings {
	base := weightedRiskScoringPreset()
	base.Preset = "healthcare"
	base.Weights = ComponentWeights{Exposure: 20, Criticality: 25, Findings: 25, CTEM: 30}
	base.CTEMPoints.Enabled = true
	base.CTEMPoints.PHIExposed = 40
	base.CTEMPoints.PIIExposed = 30
	base.CTEMPoints.HighRiskCompliance = 25
	return base
}

func ecommerceRiskScoringPreset() RiskScoringSettings {
	base := weightedRiskScoringPreset()
	base.Preset = "ecommerce"
	base.Weights = ComponentWeights{Exposure: 40, Criticality: 20, Findings: 30, CTEM: 10}
	base.ExposureScores.Public = 90
	return base
}

func governmentRiskScoringPreset() RiskScoringSettings {
	base := weightedRiskScoringPreset()
	base.Preset = "government"
	base.Weights = ComponentWeights{Exposure: 20, Criticality: 30, Findings: 20, CTEM: 30}
	base.CTEMPoints.Enabled = true
	base.CTEMPoints.RestrictedData = 35
	base.CTEMPoints.HighRiskCompliance = 30
	return base
}

// MinScoreFactor is the lowest value a factor score of the exposure or
// criticality maps may take (the "not rated" criticality is exempt).
const MinScoreFactor = 10

// ValidateForSave is Validate plus the rules a new save must meet so a body
// cannot silently zero or invert the scoring: every exposure score and every
// rated-criticality score is at least MinScoreFactor, exposure scores do not
// rise as exposure falls (public >= restricted >= private >= isolated), and
// criticality scores do not rise as criticality falls (critical >= high >=
// medium >= low). "unknown" exposure and "none" (not rated) criticality are
// deliberately outside the ordering (the default rates them high). It is not part of Validate because Validate also
// runs over the whole stored settings on every section's save, and a stored
// value that predates these rules must not block unrelated saves.
func (s *RiskScoringSettings) ValidateForSave() error {
	if err := s.Validate(); err != nil {
		return err
	}
	e := s.ExposureScores
	for name, v := range map[string]int{
		"public": e.Public, "restricted": e.Restricted, "private": e.Private,
		"isolated": e.Isolated, "unknown": e.Unknown,
	} {
		if v < MinScoreFactor {
			return fmt.Errorf("%w: exposure score '%s' must be at least %d", shared.ErrValidation, name, MinScoreFactor)
		}
	}
	if !(e.Public >= e.Restricted && e.Restricted >= e.Private && e.Private >= e.Isolated) {
		return fmt.Errorf("%w: exposure scores must not increase as exposure falls (public >= restricted >= private >= isolated)", shared.ErrValidation)
	}
	c := s.CriticalityScores
	for name, v := range map[string]int{
		"critical": c.Critical, "high": c.High, "medium": c.Medium, "low": c.Low,
	} {
		if v < MinScoreFactor {
			return fmt.Errorf("%w: criticality score '%s' must be at least %d", shared.ErrValidation, name, MinScoreFactor)
		}
	}
	if !(c.Critical >= c.High && c.High >= c.Medium && c.Medium >= c.Low) {
		return fmt.Errorf("%w: criticality scores must not increase as criticality falls (critical >= high >= medium >= low)", shared.ErrValidation)
	}
	return nil
}

// Validate validates the risk scoring settings.
func (s *RiskScoringSettings) Validate() error {
	sum := s.Weights.Exposure + s.Weights.Criticality + s.Weights.Findings + s.Weights.CTEM
	if sum != 100 {
		return fmt.Errorf("%w: component weights must sum to 100, got %d", shared.ErrValidation, sum)
	}
	for name, w := range map[string]int{
		"exposure": s.Weights.Exposure, "criticality": s.Weights.Criticality,
		"findings": s.Weights.Findings, "ctem": s.Weights.CTEM,
	} {
		if w < 0 || w > 100 {
			return fmt.Errorf("%w: weight '%s' must be 0-100, got %d", shared.ErrValidation, name, w)
		}
	}
	// With CTEM points off the CTEM weight is shared out over the other three
	// components; when they all weigh 0 there is nothing to share it with and
	// every asset would score 0.
	if !s.CTEMPoints.Enabled && s.Weights.Exposure+s.Weights.Criticality+s.Weights.Findings == 0 {
		return fmt.Errorf("%w: enable CTEM points or give exposure, criticality or findings a weight", shared.ErrValidation)
	}
	for name, v := range map[string]int{
		"public": s.ExposureScores.Public, "restricted": s.ExposureScores.Restricted,
		"private": s.ExposureScores.Private, "isolated": s.ExposureScores.Isolated,
		"unknown": s.ExposureScores.Unknown,
	} {
		if v < 0 || v > 100 {
			return fmt.Errorf("%w: exposure score '%s' must be 0-100", shared.ErrValidation, name)
		}
	}
	for name, v := range map[string]int{
		"critical": s.CriticalityScores.Critical, "high": s.CriticalityScores.High,
		"medium": s.CriticalityScores.Medium, "low": s.CriticalityScores.Low,
		"none": s.CriticalityScores.None,
	} {
		if v < 0 || v > 100 {
			return fmt.Errorf("%w: criticality score '%s' must be 0-100", shared.ErrValidation, name)
		}
	}
	for name, m := range map[string]float64{
		"public": s.ExposureMultipliers.Public, "restricted": s.ExposureMultipliers.Restricted,
		"private": s.ExposureMultipliers.Private, "isolated": s.ExposureMultipliers.Isolated,
		"unknown": s.ExposureMultipliers.Unknown,
	} {
		if m < 0.1 || m > 3.0 {
			return fmt.Errorf("%w: exposure multiplier '%s' must be 0.1-3.0", shared.ErrValidation, name)
		}
	}
	if s.FindingImpact.Mode != "count" && s.FindingImpact.Mode != "severity_weighted" {
		return fmt.Errorf("%w: finding impact mode must be 'count' or 'severity_weighted'", shared.ErrValidation)
	}
	if s.FindingImpact.FindingCap < 1 || s.FindingImpact.FindingCap > 100 {
		return fmt.Errorf("%w: finding_cap must be 1-100", shared.ErrValidation)
	}
	if s.FindingImpact.PerFindingPoints < 1 || s.FindingImpact.PerFindingPoints > 50 {
		return fmt.Errorf("%w: per_finding_points must be 1-50", shared.ErrValidation)
	}
	for name, w := range map[string]int{
		"critical": s.FindingImpact.SeverityWeights.Critical,
		"high":     s.FindingImpact.SeverityWeights.High,
		"medium":   s.FindingImpact.SeverityWeights.Medium,
		"low":      s.FindingImpact.SeverityWeights.Low,
		"info":     s.FindingImpact.SeverityWeights.Info,
	} {
		if w < 0 || w > 50 {
			return fmt.Errorf("%w: severity weight '%s' must be 0-50", shared.ErrValidation, name)
		}
	}
	if s.CTEMPoints.Enabled {
		for name, p := range map[string]int{
			"internet_accessible":  s.CTEMPoints.InternetAccessible,
			"pii_exposed":          s.CTEMPoints.PIIExposed,
			"phi_exposed":          s.CTEMPoints.PHIExposed,
			"high_risk_compliance": s.CTEMPoints.HighRiskCompliance,
			"restricted_data":      s.CTEMPoints.RestrictedData,
		} {
			if p < 0 || p > 100 {
				return fmt.Errorf("%w: CTEM points '%s' must be 0-100", shared.ErrValidation, name)
			}
		}
	}
	if !(s.RiskLevels.CriticalMin > s.RiskLevels.HighMin &&
		s.RiskLevels.HighMin > s.RiskLevels.MediumMin &&
		s.RiskLevels.MediumMin > s.RiskLevels.LowMin &&
		s.RiskLevels.LowMin > 0) {
		return fmt.Errorf("%w: risk levels must be ordered: critical > high > medium > low > 0", shared.ErrValidation)
	}
	if s.RiskLevels.CriticalMin > 100 || s.RiskLevels.LowMin < 1 {
		return fmt.Errorf("%w: risk levels must be between 1-100", shared.ErrValidation)
	}
	switch s.ScoreCompositionMode {
	case "", ScoreCompositionMultiply, ScoreCompositionAmplifyHeadroom, ScoreCompositionLikelihoodImpact:
		// "" resolves to multiply.
	default:
		return fmt.Errorf("%w: score_composition_mode must be 'likelihood_impact', 'multiply' or 'amplify_headroom'", shared.ErrValidation)
	}
	return nil
}

// =============================================================================
// Default Settings
// =============================================================================

// DefaultSettings returns the default settings for a new tenant.
func DefaultSettings() Settings {
	return Settings{
		General: GeneralSettings{
			Timezone: "UTC",
			Language: "en",
			Industry: "",
			Website:  "",
		},
		Security: SecuritySettings{
			MFARequired:           false,
			IPWhitelist:           []string{},
			AllowedDomains:        []string{},
			EmailVerificationMode: EmailVerificationAuto, // Smart: require iff SMTP configured
			// The organization's own templates run unless it turns them off
			// (research note 549 OD-9).
			AllowSensorCustomTemplates: true,
		},
		Branding: BrandingSettings{
			PrimaryColor: "#3B82F6", // Blue
			LogoDarkURL:  "",
		},
		RiskScoring: DefaultRiskScoringPreset(),
		Pentest: PentestSettings{
			CampaignTypes: []ConfigOption{
				{Value: "external", Label: "External network"},
				{Value: "internal", Label: "Internal network"},
				{Value: "web_app", Label: "Web Application"},
				{Value: "mobile", Label: "Mobile Application"},
				{Value: "api", Label: "API Testing"},
				{Value: "network", Label: "Network Pentest"},
				{Value: "social_engineering", Label: "Social Engineering"},
				{Value: "physical", Label: "Physical Security"},
				{Value: "cloud", Label: "Cloud Infrastructure"},
				{Value: "wireless", Label: "Wireless Network"},
			},
			Methodologies: []ConfigOption{
				{Value: "OWASP", Label: "OWASP Testing Guide"},
				{Value: "PTES", Label: "PTES"},
				{Value: "NIST", Label: "NIST SP 800-115"},
				{Value: "OSSTMM", Label: "OSSTMM"},
				{Value: "CREST", Label: "CREST"},
			},
		},
		// New organizations get vulnerability matching on (RFC-066 O4);
		// organizations created before keep it off until an admin enables it.
		VulnMatching: VulnMatchingSettings{Enabled: true},
	}
}

// =============================================================================
// Settings Validation
// =============================================================================

// Validate validates the settings.
func (s *Settings) Validate() error {
	if err := s.General.Validate(); err != nil {
		return fmt.Errorf("general settings: %w", err)
	}
	if err := s.Security.Validate(); err != nil {
		return fmt.Errorf("security settings: %w", err)
	}
	if err := s.Branding.Validate(); err != nil {
		return fmt.Errorf("branding settings: %w", err)
	}
	if err := s.Branch.Validate(); err != nil {
		return fmt.Errorf("branch settings: %w", err)
	}
	if err := s.RiskScoring.Validate(); err != nil {
		return fmt.Errorf("risk scoring settings: %w", err)
	}
	if err := s.Pentest.Validate(); err != nil {
		return fmt.Errorf("pentest settings: %w", err)
	}
	if err := s.AssetLifecycle.Validate(); err != nil {
		return fmt.Errorf("asset_lifecycle settings: %w", err)
	}
	if err := s.Retest.Validate(); err != nil {
		return fmt.Errorf("retest settings: %w", err)
	}
	if err := s.Closure.Validate(); err != nil {
		return fmt.Errorf("closure settings: %w", err)
	}
	if err := s.LicensePolicy.Normalize(); err != nil {
		return fmt.Errorf("%w: %s", shared.ErrValidation, err.Error())
	}
	if err := s.EmergingThreats.Validate(); err != nil {
		return err
	}
	if err := s.OwnerConfirmation.Validate(); err != nil {
		return err
	}
	if err := s.APIKeys.Validate(); err != nil {
		return err
	}
	if err := s.VulnMatching.Validate(); err != nil {
		return fmt.Errorf("vuln_matching settings: %w", err)
	}
	if err := s.AssetReconciliation.Validate(); err != nil {
		return fmt.Errorf("asset_reconciliation settings: %w", err)
	}
	return nil
}

// Validate validates branch settings.
func (s *BranchSettings) Validate() error {
	if len(s.TypeRules) > 0 {
		return s.TypeRules.Validate()
	}
	return nil
}

// Validate validates general settings.
func (s *GeneralSettings) Validate() error {
	// Validate timezone
	if s.Timezone != "" && !isValidTimezone(s.Timezone) {
		return fmt.Errorf("%w: invalid timezone", shared.ErrValidation)
	}
	// Validate language
	if s.Language != "" && !isValidLanguage(s.Language) {
		return fmt.Errorf("%w: invalid language", shared.ErrValidation)
	}
	// Validate website URL
	if s.Website != "" {
		if _, err := url.ParseRequestURI(s.Website); err != nil {
			return fmt.Errorf("%w: invalid website URL", shared.ErrValidation)
		}
	}
	return nil
}

// WriteLanguage is the code of the language people and AI applications write
// stored text in, and "" when the organization has not chosen one.
func (s *GeneralSettings) WriteLanguage() string {
	if s.Language == "" || !isValidLanguage(s.Language) || s.Language == "en" && !s.LanguageChosen {
		return ""
	}
	return s.Language
}

// Validate validates security settings.
func (s *SecuritySettings) Validate() error {
	if err := scanident.CheckUserAgents(s.ToolHTTPUserAgent, s.ToolHTTPUserAgents); err != nil {
		return fmt.Errorf("tool_http_user_agent: %w", err)
	}
	if err := scanident.CheckQuery(s.ToolHTTPQuery); err != nil {
		return fmt.Errorf("tool_http_query: %w", err)
	}
	if err := scanident.CheckHeaders(s.ToolHTTPHeaders, scanident.MaxOrganizationHeaders, false); err != nil {
		return fmt.Errorf("tool_http_headers: %w", err)
	}
	// The re-verification policy: critical actions keep the platform floor.
	if s.StepUp != nil {
		if err := s.StepUp.Validate(); err != nil {
			return err
		}
	}
	// Validate email verification mode
	if !s.EmailVerificationMode.IsValid() {
		return fmt.Errorf("%w: email_verification_mode must be one of: auto, always, never", shared.ErrValidation)
	}
	// Validate IP whitelist
	for _, ip := range s.IPWhitelist {
		if !isValidIPOrCIDR(ip) {
			return fmt.Errorf("%w: invalid IP address or CIDR: %s", shared.ErrValidation, ip)
		}
	}
	// Validate allowed domains
	for _, domain := range s.AllowedDomains {
		if !isValidDomain(domain) {
			return fmt.Errorf("%w: invalid domain: %s", shared.ErrValidation, domain)
		}
	}
	if !s.PersonalAccounts.IsValid() {
		return fmt.Errorf("%w: personal_accounts must be one of: allowed, allowed_with_mfa, blocked", shared.ErrValidation)
	}
	if !s.Invitees.IsValid() {
		return fmt.Errorf("%w: invitees must be one of: any, verified_domains, allow_list", shared.ErrValidation)
	}
	if s.Invitees == InviteesAllowList && len(s.AllowedDomains) == 0 {
		return fmt.Errorf("%w: invitees allow_list needs at least one allowed domain", shared.ErrValidation)
	}
	if len(s.SSOExceptions) > 100 {
		return fmt.Errorf("%w: at most 100 sso exceptions", shared.ErrValidation)
	}
	return nil
}

// Validate validates branding settings.
func (s *BrandingSettings) Validate() error {
	// Validate primary color (hex format)
	if s.PrimaryColor != "" && !isValidHexColor(s.PrimaryColor) {
		return fmt.Errorf("%w: invalid primary color (use hex format, e.g., #3B82F6)", shared.ErrValidation)
	}
	// Validate logo dark URL
	if s.LogoDarkURL != "" {
		if _, err := url.ParseRequestURI(s.LogoDarkURL); err != nil {
			return fmt.Errorf("%w: invalid logo dark URL", shared.ErrValidation)
		}
	}
	// Validate logo data (base64)
	if s.LogoData != "" {
		if err := validateLogoData(s.LogoData); err != nil {
			return err
		}
	}
	return nil
}

// =============================================================================
// Conversion Helpers
// =============================================================================

// ToMap converts Settings to map[string]any for storage.
func (s *Settings) ToMap() map[string]any {
	data, _ := json.Marshal(s)
	var result map[string]any
	_ = json.Unmarshal(data, &result)
	return result
}

// SettingsFromMap converts map[string]any to Settings.
//
// Each section is decoded on its own (SettingsFromMapChecked): a section that
// cannot be decoded falls back to its default without affecting the others.
// Enforcement points that must fail closed on a corrupt security section use
// Tenant.SecuritySettingsStrict instead.
func SettingsFromMap(m map[string]any) Settings {
	settings, _ := SettingsFromMapChecked(m)
	return settings
}

// =============================================================================
// Validation Helpers
// =============================================================================

// isValidTimezone accepts any IANA time zone name ("Europe/Berlin",
// "America/Argentina/Buenos_Aires", "UTC"). The zone database is embedded in
// the binary (time/tzdata), so the answer does not depend on the host. The
// readers (alert quiet hours, scan approval clocks) load it the same way.
// "Local" is refused: it would mean the server's own zone.
func isValidTimezone(tz string) bool {
	if tz == "" || tz == "Local" || len(tz) > 64 {
		return false
	}
	_, err := time.LoadLocation(tz)
	return err == nil
}

// Valid languages
var validLanguages = map[string]bool{
	"en": true,
	"vi": true,
	"ja": true,
	"ko": true,
	"zh": true,
}

func isValidLanguage(lang string) bool {
	return validLanguages[lang]
}

func isValidIPOrCIDR(s string) bool {
	// Try parsing as CIDR
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	// Try parsing as IP
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	return false
}

func isValidDomain(domain string) bool {
	// Simple domain validation
	if len(domain) < 3 || len(domain) > 253 {
		return false
	}
	// Must contain at least one dot
	if !strings.Contains(domain, ".") {
		return false
	}
	// No spaces or special characters
	for _, c := range domain {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func isValidHexColor(color string) bool {
	if len(color) != 7 || color[0] != '#' {
		return false
	}
	for _, c := range color[1:] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// validateLogoData validates base64 logo data.
// Max size: 150KB (after base64 encoding ~200KB string)
// Allowed formats: image/jpeg, image/png, image/webp
func validateLogoData(data string) error {
	// Check for data URL prefix
	if !strings.HasPrefix(data, "data:image/") {
		return fmt.Errorf("%w: logo must be a data URL (data:image/...)", shared.ErrValidation)
	}

	// Check allowed formats
	validPrefixes := []string{
		"data:image/jpeg;base64,",
		"data:image/jpg;base64,",
		"data:image/png;base64,",
		"data:image/webp;base64,",
	}

	hasValidPrefix := false
	for _, prefix := range validPrefixes {
		if strings.HasPrefix(data, prefix) {
			hasValidPrefix = true
			break
		}
	}
	if !hasValidPrefix {
		return fmt.Errorf("%w: logo must be JPEG, PNG, or WebP format", shared.ErrValidation)
	}

	// Check size (base64 encoded string length)
	// 150KB binary = ~200KB base64
	maxLen := 200 * 1024 // 200KB
	if len(data) > maxLen {
		return fmt.Errorf("%w: logo too large (max 150KB)", shared.ErrValidation)
	}

	return nil
}

// =============================================================================
// Tenant Settings Methods
// =============================================================================

// TypedSettings returns the settings as a typed Settings struct.
func (t *Tenant) TypedSettings() Settings {
	return SettingsFromMap(t.settings)
}

// UpdateSettings updates the tenant settings with a typed Settings struct.
func (t *Tenant) UpdateSettings(settings Settings) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	t.settings = settings.ToMap()
	t.updatedAt = time.Now().UTC()
	return nil
}

// UpdateGeneralSettings updates only the general settings.
func (t *Tenant) UpdateGeneralSettings(general GeneralSettings) error {
	if err := general.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.General = general
	return t.UpdateSettings(settings)
}

// UpdateSecuritySettings updates only the security settings.
func (t *Tenant) UpdateSecuritySettings(security SecuritySettings) error {
	if err := security.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.Security = security
	return t.UpdateSettings(settings)
}

// UpdateBrandingSettings updates only the branding settings.
func (t *Tenant) UpdateBrandingSettings(branding BrandingSettings) error {
	if err := branding.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.Branding = branding
	return t.UpdateSettings(settings)
}

// UpdateBranchSettings updates only the branch naming convention settings.
func (t *Tenant) UpdateBranchSettings(bs BranchSettings) error {
	if err := bs.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.Branch = bs
	return t.UpdateSettings(settings)
}

// UpdatePentestSettings updates only the pentest settings.
func (t *Tenant) UpdatePentestSettings(ps PentestSettings) error {
	if err := ps.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.Pentest = ps
	return t.UpdateSettings(settings)
}

// UpdateFindingCorrelationSettings updates only the correlation switches.
func (t *Tenant) UpdateFindingCorrelationSettings(fc FindingCorrelationSettings) error {
	settings := t.TypedSettings()
	settings.FindingCorrelation = fc
	return t.UpdateSettings(settings)
}

// UpdateRiskScoringSettings updates only the risk scoring settings.
func (t *Tenant) UpdateRiskScoringSettings(rs RiskScoringSettings) error {
	if err := rs.ValidateForSave(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.RiskScoring = rs
	return t.UpdateSettings(settings)
}

// UpdateLicensePolicySettings updates only the license policy.
func (t *Tenant) UpdateLicensePolicySettings(p licensepolicy.Policy) error {
	if err := p.Normalize(); err != nil {
		return fmt.Errorf("%w: %s", shared.ErrValidation, err.Error())
	}
	settings := t.TypedSettings()
	settings.LicensePolicy = p
	return t.UpdateSettings(settings)
}

// UpdateVulnMatchingSettings updates only the vulnerability matching policy.
func (t *Tenant) UpdateVulnMatchingSettings(vm VulnMatchingSettings) error {
	if err := vm.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.VulnMatching = vm
	return t.UpdateSettings(settings)
}

// UpdateRetestSettings updates only the auto-retest settings (RFC-039).
func (t *Tenant) UpdateRetestSettings(rs RetestSettings) error {
	if err := rs.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.Retest = rs
	return t.UpdateSettings(settings)
}

// UpdateAssetLifecycleSettings updates only the asset-lifecycle
// settings. The DryRunCompletedAt-before-Enabled guard lives in
// AssetLifecycleSettings.Validate; the service layer is responsible
// for stamping that timestamp after a successful dry-run, not this
// entity method.
func (t *Tenant) UpdateAssetLifecycleSettings(al AssetLifecycleSettings) error {
	if err := al.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.AssetLifecycle = al
	return t.UpdateSettings(settings)
}

// EffectiveStepUp is the re-verification policy in force: the stored one
// clamped to the platform floor, or stepup.LegacyPolicy when none is stored.
func (s SecuritySettings) EffectiveStepUp() stepup.Policy {
	return stepup.Effective(s.StepUp)
}
