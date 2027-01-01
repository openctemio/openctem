import type {
  IdentHeader,
  IdentQuery,
  PlatformIdentLayer,
} from '@/features/sensors/lib/scan-identification'

/**
 * Tenant Settings Types
 *
 * Type definitions for tenant/organization settings
 */

// ============================================
// GENERAL SETTINGS
// ============================================

export interface GeneralSettings {
  timezone: string
  language: string
  /** The language the organization chose, absent when it chose none. */
  write_language?: string
  industry: string
  website: string
}

export interface UpdateGeneralSettingsInput {
  timezone?: string
  language?: string
  industry?: string
  website?: string
}

// ============================================
// SECURITY SETTINGS
// ============================================

/**
 * Email verification mode controls whether new users in this tenant must
 * verify their email address before login.
 *   - "auto"   = require verification iff SMTP is configured (default)
 *   - "always" = members must have a verified address to enter this organization
 *     (the operator must configure SMTP)
 * Verification belongs to the account, so no organization setting can skip it.
 */
export type EmailVerificationMode = 'auto' | 'always'

export interface SecuritySettings {
  mfa_required: boolean
  /** Owners and admins must use 2FA (on for new organizations). */
  mfa_required_for_admins?: boolean
  /**
   * The platform's lowest two-factor requirement. mfa_required and
   * mfa_required_for_admins already include it: an organization can require
   * more, never less.
   */
  platform_mfa_floor?: 'none' | 'admins' | 'everyone'
  ip_whitelist: string[]
  allowed_domains: string[]
  email_verification_mode: EmailVerificationMode
  /**
   * Jobs with private targets go only to sensors that enforce a sensor-local
   * policy (api RFC-040 §5.7). Absent on APIs without it.
   */
  require_sensor_local_policy_for_private_targets?: boolean
  /** research/25 D3: off unless an owner enables it; enabling is audited. */
  allow_sensor_interactsh?: boolean
  allow_sensor_custom_templates?: boolean
  /** High-risk automations and AI knowledge wait for a second person (off by default). */
  high_risk_second_approver?: boolean
  /** Turned off, still on until this time. Only the platform writes it. */
  high_risk_second_approver_off_at?: string
  /** api RFC-060 §4.1: the User-Agent of the organization's scan tools ('' none). */
  tool_http_user_agent?: string
  /** api RFC-060 §4.1: refuse scan tools that skip TLS verification. */
  forbid_tool_insecure_tls?: boolean
  /** Scans may check whether a key found in source code still works (off by default). */
  check_leaked_keys?: boolean
  /** The server forbids that check for every organization (read only). */
  leaked_key_check_forbidden?: boolean
  /** Scan identification headers of the organization (free names and values). */
  tool_http_headers?: IdentHeader[]
  /** A User-Agent rotation list instead of tool_http_user_agent (at most 200). */
  tool_http_user_agents?: string[]
  /** The identification query parameter added to every request URL. */
  tool_http_query?: IdentQuery | null
  /** Every request of the organization's scans must carry a header or the query parameter. */
  tool_http_identification_required?: boolean
  /** The platform's layer of the scan identification markers (read-only, GET only). */
  platform_scan_identification?: PlatformIdentLayer
  /**
   * The caller's IP as the API sees it (read-only, GET only). Shown next to the
   * IP allowlist so an owner does not lock themselves out.
   */
  current_ip?: string
  /** Set by the platform administrator; read-only here. */
  sso_enforced?: boolean
  /** Whether personal email accounts may join (api RFC-058). */
  personal_accounts?: PersonalAccountsPolicy
  /** Who may be invited (api RFC-095). */
  invitees?: InviteesPolicy
  /**
   * The organization has verified at least one email domain. Without one,
   * people can only be invited, never added directly (GET only).
   */
  has_verified_domain?: boolean
  /** Outside people no organization manages need an end of access. */
  external_access_end_required?: boolean
  /** Members who may sign in without SSO while it is enforced. */
  sso_exceptions?: SSOException[]
  /** SSO newcomers wait for an administrator's approval (api RFC-058). */
  jit_requires_approval?: boolean
  /** A sign-in through the organization's own IdP must carry its MFA proof. */
  sso_require_mfa_evidence?: boolean
  /** Re-verification (step-up) policy in force, per risk tier. */
  step_up?: StepUpPolicy
}

/** How often a tier asks the person to confirm their identity again. */
export type StepUpMode = 'every_time' | 'once_per_window' | 'off'
export type StepUpWindow = '10m' | '1h' | '4h' | '8h' | 'session'
export interface StepUpRule {
  mode: StepUpMode
  window?: StepUpWindow
}
export interface StepUpPolicy {
  critical: StepUpRule
  sensitive: StepUpRule
  routine: StepUpRule
}

export type PersonalAccountsPolicy = 'allowed' | 'allowed_with_mfa' | 'blocked'

export type InviteesPolicy = 'any' | 'verified_domains' | 'allow_list'

export interface SSOException {
  user_id: string
  reason: string
  /** RFC 3339, at most 90 days ahead. */
  expires_at: string
}

/** What turning on a two-factor rule ends (connections) or may end (API keys). */
export interface TwoFactorImpactCounts {
  connections: number
  api_keys: number
}

/** Whom a two-factor rule covers: set_up, by_provider and to_do add up to covered. */
export interface TwoFactorPeople {
  covered: number
  set_up: number
  /** Sign in through the organization's own identity provider. */
  by_provider: number
  /** Sign-in refuses them until they act. */
  to_do: number
  /** The part of to_do that cannot set it up here. */
  cannot: number
  /** The person asking has to act first. */
  you_to_do: boolean
}

/** What a two-factor rule would end and whom it touches, asked before it is saved. */
export interface TwoFactorImpact extends TwoFactorImpactCounts {
  /** Left out by a server without two-factor sign-in. */
  people?: TwoFactorPeople
}

export interface UpdateSecuritySettingsInput {
  /** Also revoke the API keys of covered members who have no second factor. */
  revoke_api_keys_without_factor?: boolean
  mfa_required?: boolean
  mfa_required_for_admins?: boolean
  ip_whitelist?: string[]
  allowed_domains?: string[]
  email_verification_mode?: EmailVerificationMode
  require_sensor_local_policy_for_private_targets?: boolean
  /** research/25 D3: off unless an owner enables it; enabling is audited. */
  allow_sensor_interactsh?: boolean
  allow_sensor_custom_templates?: boolean
  /** High-risk automations and AI knowledge wait for a second person (off by default). */
  high_risk_second_approver?: boolean
  tool_http_user_agent?: string
  forbid_tool_insecure_tls?: boolean
  check_leaked_keys?: boolean
  /** Replaces the organization's scan identification headers. */
  tool_http_headers?: IdentHeader[]
  /** Replaces the rotation list ([] none). */
  tool_http_user_agents?: string[]
  /** Replaces the query parameter (a blank name and value: none). */
  tool_http_query?: IdentQuery
  tool_http_identification_required?: boolean
  personal_accounts?: PersonalAccountsPolicy
  invitees?: InviteesPolicy
  external_access_end_required?: boolean
  /** Replaces the whole list. */
  sso_exceptions?: SSOException[]
  jit_requires_approval?: boolean
  sso_require_mfa_evidence?: boolean
  /** Replaces the re-verification policy (owner only; critical keeps its floor). */
  step_up?: StepUpPolicy
}

// ============================================
// BRANDING SETTINGS
// ============================================

export interface BrandingSettings {
  primary_color: string
  logo_dark_url: string
  logo_data?: string // Base64 encoded logo image
}

export interface UpdateBrandingSettingsInput {
  primary_color?: string
  logo_dark_url?: string
  logo_data?: string | null // Base64 encoded logo, null to remove
}

// ============================================
// RISK SCORING SETTINGS
// ============================================

export interface ComponentWeights {
  exposure: number
  criticality: number
  findings: number
  ctem: number
}

export interface ExposureScoreConfig {
  public: number
  restricted: number
  private: number
  isolated: number
  unknown: number
}

export interface ExposureMultiplierConfig {
  public: number
  restricted: number
  private: number
  isolated: number
  unknown: number
}

export interface CriticalityScoreConfig {
  critical: number
  high: number
  medium: number
  low: number
  none: number
}

export interface SeverityWeightConfig {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface FindingImpactConfig {
  mode: 'count' | 'severity_weighted'
  per_finding_points: number
  finding_cap: number
  severity_weights: SeverityWeightConfig
}

export interface CTEMPointsConfig {
  enabled: boolean
  internet_accessible: number
  pii_exposed: number
  phi_exposed: number
  high_risk_compliance: number
  restricted_data: number
}

export interface RiskLevelConfig {
  critical_min: number
  high_min: number
  medium_min: number
  low_min: number
}

/**
 * How the exposure multiplier composes with the weighted base score.
 *   - "multiply"          = historical `raw × multiplier` (default; may pin at 100)
 *   - "amplify_headroom"  = de-saturated `raw + (multiplier−1)·(100−raw)`; the
 *                           exposure boost fills the remaining headroom instead of
 *                           overflowing past 100, improving ranking at the top.
 * Empty/absent is treated as "multiply".
 */
export type ScoreCompositionMode = 'likelihood_impact' | 'multiply' | 'amplify_headroom'

export interface RiskScoringSettings {
  preset?: string
  weights: ComponentWeights
  exposure_scores: ExposureScoreConfig
  exposure_multipliers: ExposureMultiplierConfig
  criticality_scores: CriticalityScoreConfig
  finding_impact: FindingImpactConfig
  ctem_points: CTEMPointsConfig
  risk_levels: RiskLevelConfig
  score_composition_mode?: ScoreCompositionMode
  /**
   * When true, a finding on an asset with no assigned owner is never classified
   * below P2 priority. It is a strict floor (only ever raises a P3 to P2, never
   * lowers anything and never touches P0/P1). Off by default (opt-in).
   */
  floor_unowned_at_p2?: boolean
}

/** Assets that move from one risk band to another. */
export interface RiskBandChange {
  from: string
  to: string
  count: number
}

/** One listed asset of a scoring preview (the largest changes you may see). */
export interface RiskImpactAsset {
  asset_id: string
  asset_name: string
  asset_type: string
  current_score: number
  new_score: number
  current_level: string
  new_level: string
}

/** What applying new risk scoring settings would do to every asset. */
export interface RiskImpact {
  total_assets: number
  changed: number
  raised: number
  lowered: number
  changed_bands: number
  band_changes: RiskBandChange[]
  top_changes: RiskImpactAsset[]
}

/** Open findings that move from one priority class to another. */
export interface PriorityClassChange {
  from: string
  to: string
  count: number
}

/** What a change of the ownership floor would do to the open findings. */
export interface PriorityImpact {
  open_findings: number
  changed: number
  raised: number
  lowered: number
  class_changes: PriorityClassChange[]
  deadlines_tightened: number
  tickets_affected: number
  manual_overrides_kept: number
}

/** GET /settings/risk-scoring/last-model-change; null when no finding was ranked by it yet. */
export interface LastModelChangeResponse {
  change: {
    /** The scoring change, for the findings filter `p0_by_scoring_change`. */
    id: number
    /** The reader does not see every asset: the counts are the organization's, the list is theirs. */
    limited: boolean
    at: string
    finished: boolean
    findings_checked: number
    findings_raised: number
    raised_to_p0: number
    findings_lowered: number
    deadlines_tightened: number
    /** The most urgent ones the reader may see; assets_total counts them all. */
    assets: {
      id: string
      name: string
      priority_class: string
      open_findings: number
      /** The exposure on record: never public, although the asset was reached. */
      exposure: string
    }[]
    assets_total: number
  } | null
}

/** POST /settings/risk-scoring/preview: a whole-organization dry run. */
export interface RiskScoringPreviewResponse {
  assets: RiskImpact
  affects_priority: boolean
  findings?: PriorityImpact
}

/** PATCH /settings/risk-scoring: the recompute runs in the background. */
export interface UpdateRiskScoringResponse {
  config: RiskScoringSettings
  recompute: 'queued'
  scoring_version?: number
}

export interface RecalculateResponse {
  assets_queued: number
}

export interface PresetInfo {
  name: string
  config: RiskScoringSettings
}

// ============================================
// COMBINED SETTINGS
// ============================================

export interface PentestConfigOption {
  value: string
  label: string
}

export interface PentestSettings {
  campaign_types?: PentestConfigOption[] | null
  methodologies?: PentestConfigOption[] | null
  /** A campaign cannot start testing without a signed authorization letter. */
  require_authorization_before_start?: boolean
}

/** Top-level settings sections, as keyed in TenantSettings.etags. */
export type SettingsSectionKey =
  | 'general'
  | 'security'
  | 'branding'
  | 'branch'
  | 'ai'
  | 'risk_scoring'
  | 'pentest'
  | 'asset_identity'
  | 'asset_lifecycle'
  | 'retest'
  | 'vuln_matching'
  | 'closure'

export interface TenantSettings {
  general: GeneralSettings
  /** Owners and admins only (absent for other roles). */
  security?: SecuritySettings
  branding: BrandingSettings
  /** Owners and admins only (absent for other roles). */
  risk_scoring?: RiskScoringSettings
  pentest?: PentestSettings
  /**
   * Entity tag of each section as stored. Sent back as If-Match on the
   * section PATCH so a save never overwrites a change made since the read.
   */
  etags?: Partial<Record<SettingsSectionKey, string>>
  /** After a security change that ended AI connections or API keys. */
  access_ended?: TwoFactorImpactCounts & { failed: boolean }
}

// ============================================
// CONSTANTS
// ============================================

export const VALID_TIMEZONES = [
  { value: 'UTC', label: 'UTC' },
  { value: 'Asia/Ho_Chi_Minh', label: 'Vietnam (GMT+7)' },
  { value: 'Asia/Bangkok', label: 'Bangkok (GMT+7)' },
  { value: 'Asia/Singapore', label: 'Singapore (GMT+8)' },
  { value: 'Asia/Tokyo', label: 'Japan (GMT+9)' },
  { value: 'Asia/Seoul', label: 'Korea (GMT+9)' },
  { value: 'Asia/Shanghai', label: 'China (GMT+8)' },
  { value: 'Europe/London', label: 'London (GMT+0)' },
  { value: 'Europe/Paris', label: 'Paris (GMT+1)' },
  { value: 'America/New_York', label: 'New York (GMT-5)' },
  { value: 'America/Los_Angeles', label: 'Los Angeles (GMT-8)' },
] as const

export const VALID_LANGUAGES = [
  { value: 'en', label: 'English' },
  { value: 'vi', label: 'Tiếng Việt' },
  { value: 'ja', label: '日本語' },
  { value: 'ko', label: '한국어' },
  { value: 'zh', label: '中文' },
] as const

/**
 * The languages the field offers: those the interface and the mail are written
 * in. A stored one outside this list is still shown by its name.
 */
export const OFFERED_LANGUAGES = ['en', 'vi'] as const

export const VALID_INDUSTRIES = [
  { value: 'technology', label: 'Technology' },
  { value: 'finance', label: 'Finance & Banking' },
  { value: 'healthcare', label: 'Healthcare' },
  { value: 'ecommerce', label: 'E-commerce' },
  { value: 'government', label: 'Government' },
  { value: 'education', label: 'Education' },
  { value: 'manufacturing', label: 'Manufacturing' },
  { value: 'retail', label: 'Retail' },
  { value: 'other', label: 'Other' },
] as const

export const SESSION_TIMEOUT_OPTIONS = [
  { value: 15, label: '15 minutes' },
  { value: 30, label: '30 minutes' },
  { value: 60, label: '1 hour' },
  { value: 120, label: '2 hours' },
  { value: 240, label: '4 hours' },
  { value: 480, label: '8 hours' },
] as const
