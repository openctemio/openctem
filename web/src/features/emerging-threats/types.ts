/**
 * Emerging threats: newly published or newly exploited CVEs that match
 * software the organization runs, ranked by an exploitation-weighted score
 * (ETS). The API contract is not in the generated types yet, so the wire
 * types live here.
 */

export type AlertLevel = 'immediate' | 'digest' | 'listed'
export type AlertTier = 'confirmed' | 'possible'
export type AlertState = 'new' | 'acknowledged' | 'remediating' | 'not_affected' | 'resolved'
export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low' | ''
export type AssetTier = 'confirmed' | 'likely' | 'possible'
export type RecommendedAction =
  'patch_now' | 'confirm' | 'patch_within_sla' | 'no_action' | 'not_affected'

export interface EmergingThreatSummary {
  id: string
  vuln_id: string
  title: string
  severity: AlertSeverity
  level: AlertLevel
  tier: AlertTier
  state: AlertState
  ets: number
  in_kev: boolean
  kev_ransomware: boolean
  epss: number | null
  /**
   * Affected hosts in the caller's scope, by tier: the rows of `asset_groups`.
   * A host that serves several ports (one service asset per port) is one.
   */
  confirmed_hosts: number
  likely_hosts: number
  possible_hosts: number
  /** Affected hosts with an internet-facing service. */
  internet_facing_hosts: number
  /** Affected hosts of criticality "critical" (the crown jewels), in the caller's scope. */
  critical_hosts: number
  /** The product of the best in-scope match ('' when none is known). */
  product: string
  /** How many distinct products match, in the caller's scope. */
  product_count: number
  /**
   * The parts of ets; null when the stored parts do not add up to ets (the
   * server never sends parts that contradict the score).
   */
  ets_breakdown: EtsBreakdown | null
  last_event_kind: string
  event_at: string | null
  source_at: string | null
  /** When the threat was first found to touch the organization. */
  created_at: string
  /** When and why it closed (null and '' while it is open). */
  closed_at: string | null
  state_reason: string
  updated_at: string
}

export interface EtsBreakdown {
  exploitation: number
  severity: number
  exposure: number
  freshness: number
  /** Confidence multiplier, 0 to 1. */
  confidence: number
  total: number
}

export interface EmergingThreatAsset {
  asset_id: string
  asset_name: string
  asset_type: string
  tier: AssetTier
  confidence: number
  internet_facing: boolean
  criticality: string
  product: string
  version_seen: string
  finding_id: string
  finding_status: string
  task_id: string
}

/** One affected asset inside a host row. */
export interface EmergingThreatHostService extends EmergingThreatAsset {
  /**
   * The service within its host: the scheme, an explicit non-default port and
   * the path ("http", "https:8443"). '' for an asset not named by a URL.
   */
  label: string
}

/**
 * The affected assets of one host in one tier. Assets named by a URL of the
 * same host share a row; any other asset is a row of its own.
 */
export interface EmergingThreatHost {
  /** The host of the services, or the asset's name. */
  host: string
  /** Set when the row is one asset that is not named by a URL. */
  asset_id: string
  /** Any of the services is internet-facing. */
  internet_facing: boolean
  /** The highest criticality of the services. */
  criticality: string
  products: string[]
  versions: string[]
  services: EmergingThreatHostService[]
}

export interface EmergingThreatAssetGroup {
  tier: AssetTier
  hosts: EmergingThreatHost[]
}

export interface TimelineEvent {
  kind: string
  at: string
  source_at: string | null
  detail: Record<string, unknown> | null
}

export interface EmergingThreatDetail extends EmergingThreatSummary {
  recommended_action: RecommendedAction
  /** The source withdrew this CVE: nothing to fix (its alert is being closed). */
  rejected?: boolean
  description: string
  cvss_score: number | null
  published_at: string | null
  kev_date_added: string
  state_note: string
  state_changed_at: string | null
  suppressed_until: string | null
  can_suppress: boolean
  assets: EmergingThreatAsset[]
  /** The same assets as one row per host, by tier; a tier without an asset is left out. */
  asset_groups: EmergingThreatAssetGroup[]
  timeline: TimelineEvent[]
}

/**
 * The tabs, whatever tab is open, and the figures of the tab asked for: each
 * equals the list it opens.
 */
export interface EmergingThreatsSummaryCounts {
  affected: number
  unsure: number
  closed: number
  open: number
  /** Open alerts nobody triaged yet. */
  new: number
  immediate: number
  digest: number
  listed: number
  kev: number
  internet_facing: number
}

export interface EmergingThreatsPage {
  data: EmergingThreatSummary[]
  total: number
  page: number
  per_page: number
  total_pages: number
  summary: EmergingThreatsSummaryCounts
}

/**
 * A tab of the list. A threat is in exactly one: open with a confirmed or
 * likely host, open with only hosts of unknown version, or closed.
 */
export type ThreatView = 'affected' | 'unsure' | 'closed'
export const THREAT_VIEWS: ThreatView[] = ['affected', 'unsure', 'closed']
/** The states a tab's state filter offers; without one the tab shows them all. */
export const VIEW_STATES: Record<ThreatView, AlertState[]> = {
  affected: ['new', 'acknowledged', 'remediating'],
  unsure: ['new', 'acknowledged', 'remediating'],
  closed: ['resolved', 'not_affected'],
}

export interface ListFilters {
  view?: ThreatView
  level?: AlertLevel
  state?: AlertState
  internetOnly?: boolean
  kevOnly?: boolean
  search?: string
  page?: number
  perPage?: number
}

export type TargetState = 'acknowledged' | 'remediating' | 'new' | 'not_affected'

export const NOT_AFFECTED_REASONS = [
  'version_not_affected',
  'feature_not_used',
  'compensating_control',
  'wrong_product',
  'asset_decommissioned',
] as const
export type NotAffectedReason = (typeof NOT_AFFECTED_REASONS)[number]
export const MAX_NOTE_LENGTH = 500

export const LEVELS: AlertLevel[] = ['immediate', 'digest', 'listed']
/** Finding statuses a remediation task can still take. */
export const TASKABLE_FINDING_STATUSES = ['new', 'confirmed', 'in_progress', 'fix_applied']

/** The assets of an alert a new task can take, and the ones already in a task. */
export function splitTaskable(assets: EmergingThreatAsset[]): {
  eligible: EmergingThreatAsset[]
  alreadyInTask: EmergingThreatAsset[]
} {
  const eligible: EmergingThreatAsset[] = []
  const alreadyInTask: EmergingThreatAsset[] = []
  for (const a of assets) {
    if (!a.finding_id || !TASKABLE_FINDING_STATUSES.includes(a.finding_status)) continue
    if (a.task_id) alreadyInTask.push(a)
    else eligible.push(a)
  }
  return { eligible, alreadyInTask }
}

// ---------------------------------------------------------------- response

/** How a response is shaped: a campaign with one task per owner, or one task. */
export type ResponseMode = 'campaign' | 'task'

/** One task "Start response" creates: one owner and its findings. */
export interface ResponsePlanTask {
  owner_kind: 'group' | 'user' | 'none'
  owner_id?: string
  owner_name: string
  title: string
  findings: number
  /** The earliest deadline of the task's findings. */
  sla_deadline?: string
}

/** A finding left out because another task holds it. */
export interface ResponseSkipped {
  finding_id: string
  asset_name: string
  task_id?: string
}

/** The response an alert already has. */
export interface ResponseExisting {
  mode: ResponseMode
  campaign_id?: string
  campaign_name?: string
  task_id?: string
  created_at: string
}

/** What "Start response" would create (GET .../response). */
export interface ResponsePlan {
  mode: ResponseMode
  campaign_name?: string
  /** The suggested due date (YYYY-MM-DD). */
  due_date: string
  tasks: ResponsePlanTask[]
  skipped: ResponseSkipped[]
  has_p0: boolean
  auto_join: boolean
  existing?: ResponseExisting
}

/** What a start created (POST .../response). */
export interface ResponseResult {
  mode: ResponseMode
  campaign_id?: string
  campaign_name?: string
  tasks: { id: string; title: string; owner_name: string; findings: number }[]
  failed: { owner_name: string; findings: number; reason: string }[]
  skipped: ResponseSkipped[]
  auto_join: boolean
  already_existed: boolean
  existing?: ResponseExisting
}

/**
 * The deadline a planned task gets: the earlier of its findings' deadline
 * and the due date (YYYY-MM-DD both; the due date caps every task).
 */
export function plannedDeadline(slaDeadline: string | undefined, due: string): string {
  const sla = slaDeadline?.slice(0, 10)
  if (!sla) return due
  if (!due) return sla
  return sla < due ? sla : due
}

// ---------------------------------------------------------------- settings

export interface EmergingThreatsSettings {
  disabled: boolean
  immediate_threshold: number
  digest_threshold: number
  digest_hour: number
  quiet_hours: { enabled: boolean; start_hour: number; end_hour: number }
  quiet_override: number
  include_possible_in_immediate: boolean
  asset_names_in_messages: boolean
}

export const SETTINGS_BOUNDS = {
  immediate_threshold: [60, 90],
  digest_threshold: [20, 60],
  digest_hour: [0, 23],
  quiet_hour: [0, 23],
  quiet_override: [70, 100],
} as const

/** Field name to the i18n key of its problem. */
export type SettingsErrors = Partial<Record<string, string>>

const isInt = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n)
const within = (n: unknown, [lo, hi]: readonly [number, number]): n is number =>
  isInt(n) && n >= lo && n <= hi

/** Client-side bound checks; the API checks again. Values are i18n keys. */
export function validateSettings(s: EmergingThreatsSettings): SettingsErrors {
  const e: SettingsErrors = {}
  const b = SETTINGS_BOUNDS
  if (!within(s.immediate_threshold, b.immediate_threshold))
    e.immediate_threshold = 'emergingThreats.settings.err.immediateThreshold'
  if (!within(s.digest_threshold, b.digest_threshold))
    e.digest_threshold = 'emergingThreats.settings.err.digestThreshold'
  else if (
    within(s.immediate_threshold, b.immediate_threshold) &&
    s.digest_threshold >= s.immediate_threshold
  )
    e.digest_threshold = 'emergingThreats.settings.err.digestBelowImmediate'
  if (!within(s.digest_hour, b.digest_hour)) e.digest_hour = 'emergingThreats.settings.err.hour'
  if (!within(s.quiet_override, b.quiet_override))
    e.quiet_override = 'emergingThreats.settings.err.quietOverride'
  if (s.quiet_hours.enabled) {
    if (!within(s.quiet_hours.start_hour, b.quiet_hour))
      e.quiet_start = 'emergingThreats.settings.err.hour'
    if (!within(s.quiet_hours.end_hour, b.quiet_hour))
      e.quiet_end = 'emergingThreats.settings.err.hour'
    if (!e.quiet_start && !e.quiet_end && s.quiet_hours.start_hour === s.quiet_hours.end_hour)
      e.quiet_end = 'emergingThreats.settings.err.quietSame'
  }
  return e
}

export function formatHour(h: number): string {
  return `${String(h).padStart(2, '0')}:00`
}
