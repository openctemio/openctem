/**
 * Scan Configuration API Types
 *
 * TypeScript types for Scan Configuration Management
 * Scan configurations bind asset groups with scanners/workflows and schedules.
 */

import type { AssetSelectionDocument } from '@/features/assets/lib/asset-selection'
import type { ScanRun } from './scan-workflow-types'

// Scan types

export const SCAN_TYPES = ['workflow', 'single'] as const
export type ScanType = (typeof SCAN_TYPES)[number]

// Schedule types
export const SCHEDULE_TYPES = [
  'manual',
  'once',
  'daily',
  'weekly',
  'monthly',
  'crontab',
  'rrule',
] as const
export type ScheduleType = (typeof SCHEDULE_TYPES)[number]

// Status types
export const SCAN_CONFIG_STATUSES = ['active', 'paused', 'disabled'] as const
export type ScanConfigStatus = (typeof SCAN_CONFIG_STATUSES)[number]

// Sensor preference types
export const SENSOR_PREFERENCES = ['auto', 'tenant', 'platform'] as const
export type SensorPreference = (typeof SENSOR_PREFERENCES)[number]

// Labels for display
export const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  workflow: 'Workflow',
  single: 'Single check',
}

export const SCHEDULE_TYPE_LABELS: Record<ScheduleType, string> = {
  manual: 'Manual',
  once: 'Once',
  daily: 'Daily',
  weekly: 'Weekly',
  monthly: 'Monthly',
  crontab: 'Custom (Cron)',
  rrule: 'Recurrence rule',
}

export const SCAN_CONFIG_STATUS_LABELS: Record<ScanConfigStatus, string> = {
  active: 'Active',
  paused: 'Paused',
  disabled: 'Disabled',
}

// Display text: i18n keys scans.sensorPrefRun.<preference>.label / .description.

/**
 * A scanner_config value the API flagged as secret-looking (api RFC-032
 * Phase 0). Only the path and the reason; never the value.
 */
/** A scan's per-step overrides of capability standard params: key = step key or `*:<capability>`. */
export type ScanStepParams = Record<string, Record<string, unknown>>

export interface ScannerConfigWarning {
  /** Dotted keys, [n] for list items ("headers.Authorization", "args[2]"). */
  path: string
  reason: 'key_name' | 'known_format' | 'high_entropy' | (string & {})
}

/**
 * How each run resolves the dynamic selectors among a scan's targets
 * (`*.example.com`, CIDRs) from the inventory (RFC-068). All optional:
 * absent = CIDRs swept, active assets only, no freshness window.
 */
export interface ScanTargetOptions {
  /** `sweep` hands a CIDR to the scanner whole; `inventory` scans the known hosts in it. */
  cidr_mode?: 'liveness' | 'sweep' | 'inventory'
  /** Only assets seen in the last N days (0-365; 0 or absent = any). */
  seen_within_days?: number
  /** Also take assets marked stale or inactive (archived ones never). */
  include_stale?: boolean
  /**
   * Only the assets that came into scope since the scan's previous
   * successful run (continuous discovery, RFC-071).
   */
  new_since_last_run?: boolean
  /**
   * Hand an active scanner the names a selector or an asset group adds even
   * without proof that they resolve (default: only names seen resolving in
   * the last week).
   */
  include_unresolved?: boolean
}

/** `info`: an expected outcome (a name with no DNS answer); `warning`: needs a fix. */
export type SkipTone = 'info' | 'warning'

/** Every target a scan skips for one reason (server/docs/architecture/scan-targets.md). */
export interface SkipGroup {
  reason: string
  tone: SkipTone
  count: number
  /** Up to 200 (preview) or 25 (run); empty for reasons known only as a count. */
  targets: string[]
}

/**
 * The probe ceiling of a scan (RFC-071): passive sends nothing to the
 * targets, active probes without intrusive checks, intrusive allows them.
 */
export const SCAN_INTENSITIES = ['passive', 'active', 'intrusive'] as const
export type ScanIntensity = (typeof SCAN_INTENSITIES)[number]

/** What one selector added to a run when it started. */
export interface RunTargetExpansion {
  selector: string
  kind: 'wildcard' | 'cidr'
  /** Inventory assets it covered (at most the cap). */
  matched: number
  /** More assets than one selector may add; the most recently seen were taken. */
  capped?: boolean
  /** Up to 10 names, most recently seen first. */
  sample?: string[]
}

/**
 * Scan Configuration entity
 */
/**
 * Which detection rules a scan runs: the platform's, the organization's own
 * templates, or both. A scan's own value overrides its scan profile's.
 */
export type RuleSources = 'both' | 'platform' | 'tenant'

export interface ScanConfig {
  id: string
  tenant_id: string
  name: string
  /** An unsaved quick scan: not listed as a configuration until saved. */
  ad_hoc?: boolean
  description?: string
  asset_group_id?: string // Legacy single asset group
  asset_group_ids?: string[] // Multiple asset groups
  /** A rule that chooses assets at every run, resolved as the scan's owner. */
  asset_selection?: AssetSelectionDocument
  /** Assets the rule matches now; only in the answer of a save. */
  asset_selection_matched?: number
  /** Since when every run found no asset for the rule. */
  asset_selection_empty_since?: string
  targets?: string[] // Direct targets (individual assets or custom)
  /** Direct targets left out because they are outside the reader's access. */
  targets_hidden?: number
  /** How the run resolves `*.x` and CIDR targets (RFC-068). */
  target_options?: ScanTargetOptions
  /** The probe ceiling of every run (RFC-071). */
  intensity?: ScanIntensity
  /** Per-step overrides of standard params (workflow scans). */
  step_params?: ScanStepParams
  /** How much of the workflow each run executes. */
  depth?: 'passive' | 'standard' | 'deep'
  scan_type: ScanType
  scan_workflow_id?: string
  scanner_name?: string
  scanner_config?: Record<string, unknown>
  /** scanner_config values that look like secrets (never blocks a save). */
  scanner_config_warnings?: ScannerConfigWarning[]
  /** Rule sources the scan sets itself; '' or absent = the scan profile's. */
  rule_sources?: RuleSources | ''
  targets_per_job: number
  schedule_type: ScheduleType
  schedule_cron?: string
  /** RFC 5545 rule (RRULE parts) of an rrule schedule, in the scan timezone. */
  schedule_rrule?: string
  schedule_day?: number
  schedule_time?: string
  schedule_timezone: string
  /** The one run of a once schedule (RFC 3339, UTC). */
  schedule_run_at?: string
  next_run_at?: string
  /** A scheduled occurrence the scheduler skipped (missed by more than one interval); cleared when a later scheduled run starts. */
  last_missed_at?: string
  /** Reason code of the skip (platform_unavailable, once_grace_exceeded). */
  last_missed_reason?: string
  tags?: string[]
  run_on_tenant_runner: boolean
  sensor_preference: SensorPreference
  /** Scan zone the scan is restricted to; absent = Automatic (narrowest zone). RFC-023 D5. */
  scan_zone_id?: string | null
  profile_id?: string
  timeout_seconds: number
  /** Maximum automatic retry attempts (0 = no retry, max 10) */
  max_retries: number
  /** Initial backoff between retries in seconds (10-86400). Actual delay is exponential per attempt. */
  retry_backoff_seconds: number
  status: ScanConfigStatus
  last_run_id?: string
  last_run_at?: string
  last_run_status?: ScanLastRunStatus
  total_runs: number
  successful_runs: number
  failed_runs: number
  /** Runs that kept results but lost some work; neither a success nor a failure. */
  partial_runs?: number
  /** Triggers refused before anything was dispatched (runs with status blocked). */
  blocked_runs?: number
  /** The scan's latest run, with its real state (the list's "Last run" column). */
  last_run?: ScanLastRun
  /** The latest approval request's status, when the scan needed one. */
  approval_status?: string
  /** The scan's latest runs (at most 10), newest first: the list's run history. */
  recent_runs?: ScanRecentRun[]
  /** Name of the workflow a workflow scan runs. */
  scan_workflow_name?: string
  created_by?: string
  created_by_name?: string
  /**
   * Whether the scan has an owner who is an active member. A scheduled run
   * acts as the owner: with none (missing) or a departed one (inactive) the
   * scan is paused and an administrator takes ownership. Lists report
   * missing only. `managed`: a platform policy owns the scan (managed_by),
   * so it has no owner to take over.
   */
  owner_state?: 'ok' | 'missing' | 'inactive' | 'managed'
  /**
   * The platform policy that owns the scan (continuous coverage, automatic
   * enrichment); absent on a person's scan. A managed scan is read-only
   * here: its settings and runs belong to the policy.
   */
  managed_by?: 'coverage' | 'enrichment'
  created_at: string
  updated_at: string
}

/** One of a scan's latest runs (GET /scans `recent_runs`). */
export interface ScanRecentRun {
  id: string
  status: string
  refusal_code?: string
  created_at: string
}

/** A scan's latest run as the scan list carries it (GET /scans). */
export interface ScanLastRun {
  id: string
  status: string
  trigger_type?: string
  created_at: string
  started_at?: string
  completed_at?: string
  /** 0-100 for a live run (finished steps of the steps the run planned). */
  progress?: number
  /** Chunks inside the steps; no task started while every task is queued. */
  task_summary?: {
    total: number
    queued: number
    running: number
    completed: number
    failed: number
    canceled: number
  }
  /** Why a blocked run was refused, and the message of a blocked or failed run. */
  refusal_code?: string
  error_message?: string
}

/**
 * Scan Configuration with related entities
 */
export interface ScanConfigWithRelations extends ScanConfig {
  asset_group?: {
    id: string
    name: string
  }
  workflow?: {
    id: string
    name: string
  }
}

/**
 * Create scan configuration request
 * Either asset_group_id/asset_group_ids OR targets must be provided (can have any combination)
 */
export interface CreateScanConfigRequest {
  name: string
  description?: string
  asset_group_id?: string // Primary asset group (legacy, optional)
  asset_group_ids?: string[] // Multiple asset groups (NEW)
  /** A rule that chooses assets at every run (needs assets:read). */
  asset_selection?: AssetSelectionDocument
  targets?: string[] // Direct targets (domains, IPs, URLs)
  /** Inventory assets to scan, named by the API (at most 1000 with targets). */
  asset_ids?: string[]
  /** How each run resolves `*.x` and CIDR targets (RFC-068). */
  target_options?: ScanTargetOptions
  /** The probe ceiling; omitted = the tier the scanner or workflow probes at. */
  intensity?: ScanIntensity
  /** Per-step overrides of standard params (workflow scans). */
  step_params?: ScanStepParams
  /** How much of the workflow each run executes. */
  depth?: 'passive' | 'standard' | 'deep'
  scan_type: ScanType
  scan_workflow_id?: string
  scanner_name?: string
  scanner_config?: Record<string, unknown>
  /** Omitted or '' = the scan profile's (both without a profile). */
  rule_sources?: RuleSources | ''
  targets_per_job?: number
  schedule_type?: ScheduleType
  schedule_cron?: string
  /** RFC 5545 rule (RRULE parts) of an rrule schedule, in the scan timezone. */
  schedule_rrule?: string
  schedule_day?: number
  schedule_time?: string
  /** The one run of a once schedule (RFC 3339), a minute to a year ahead. */
  run_at?: string
  timezone?: string
  tags?: string[]
  run_on_tenant_runner?: boolean
  sensor_preference?: SensorPreference
  /** Restrict the scan to one scan zone; omit for Automatic. */
  scan_zone_id?: string | null
  profile_id?: string
  /** Max execution time in seconds (min 30, max 86400, default 3600) */
  timeout_seconds?: number
  /** Maximum automatic retry attempts (0 = no retry, max 10) */
  max_retries?: number
  /** Initial backoff seconds (10-86400, default 60). Exponential per attempt. */
  retry_backoff_seconds?: number
  /**
   * Save the scan although direct targets are refused, when every refused one
   * is covered by a scope entry waiting for approval: it starts once they are
   * approved (RFC-054 §12.8). The response says `starts_when_scope_approved`.
   */
  start_when_scope_approved?: boolean
  /**
   * Save the scan with only the direct targets the scope check allows; the
   * server records the others with their reasons on the scan and its runs
   * (RFC-054 §6.4).
   */
  skip_refused_targets?: boolean
  /**
   * Confirms targets that name a range wider than a /16. Required for such
   * a scan: the API refuses it without (LARGE_RANGE_UNCONFIRMED).
   */
  confirm_large_range?: boolean
}

/**
 * Update scan configuration request
 */
export interface UpdateScanConfigRequest {
  name?: string
  description?: string
  /** Omitted = unchanged; given = the direct targets (with asset_ids) are replaced. */
  targets?: string[]
  /** Inventory assets to scan, named by the API; given = direct targets replaced. */
  asset_ids?: string[]
  /** Omitted = unchanged; given = the scan's asset groups ([] = none). */
  asset_group_ids?: string[]
  /** Omitted: unchanged; null: removed. */
  asset_selection?: AssetSelectionDocument | null
  /** Omitted = unchanged; `{}` resets every option to its default. */
  target_options?: ScanTargetOptions
  /** Omitted = unchanged. */
  intensity?: ScanIntensity
  /** Per-step overrides of standard params (workflow scans). */
  step_params?: ScanStepParams
  /** How much of the workflow each run executes. */
  depth?: 'passive' | 'standard' | 'deep'
  scan_workflow_id?: string
  scanner_name?: string
  scanner_config?: Record<string, unknown>
  /** Omitted = unchanged; '' = inherit the scan profile's. */
  rule_sources?: RuleSources | ''
  targets_per_job?: number
  schedule_type?: ScheduleType
  schedule_cron?: string
  /** RFC 5545 rule (RRULE parts) of an rrule schedule, in the scan timezone. */
  schedule_rrule?: string
  schedule_day?: number
  schedule_time?: string
  /** The one run of a once schedule (RFC 3339), a minute to a year ahead. */
  run_at?: string
  timezone?: string
  tags?: string[]
  run_on_tenant_runner?: boolean
  sensor_preference?: SensorPreference
  /** Scan zone; empty string or null = Automatic, omit to leave unchanged */
  scan_zone_id?: string | null
  /** Pass empty string to unlink the profile, omit to leave unchanged */
  profile_id?: string
  /** Max execution time in seconds (min 30, max 86400) */
  timeout_seconds?: number
  /** Maximum automatic retry attempts (0 = disable retry, max 10) */
  max_retries?: number
  /** Initial backoff seconds between retries (10-86400) */
  retry_backoff_seconds?: number
  /** Confirms new targets that name a range wider than a /16 (LARGE_RANGE_UNCONFIRMED without). */
  confirm_large_range?: boolean
}

/**
 * Trigger scan request
 */
export interface TriggerScanRequest {
  context?: Record<string, unknown>
}

/**
 * Clone config request
 */
export interface CloneScanConfigRequest {
  name: string
}

/**
 * Bulk action request
 */
export interface BulkActionRequest {
  scan_ids: string[]
}

/**
 * Bulk action response
 */
export interface BulkActionResponse {
  successful: string[]
  failed: Array<{
    id: string
    error: string
  }>
  message: string
}

/**
 * Bulk action types
 */
export type BulkAction = 'activate' | 'pause' | 'disable' | 'delete'

/**
 * Scan configuration list filters
 */
/** Who owns a scan: a person, or a platform policy (managed scans). */
export type ScanOrigin = 'user' | 'system'

export interface ScanConfigListFilters {
  asset_group_id?: string
  scan_workflow_id?: string
  scan_type?: ScanType
  schedule_type?: ScheduleType
  status?: ScanConfigStatus
  /** Scans with any of these tags (comma-separated). */
  tag?: string
  /** Search the name and the description. */
  q?: string
  /**
   * A filter the page's controls cannot show (an OR across fields, a group), as query
   * text. The list is fetched through POST /scans/search (features/scans/api).
   */
  fq?: string
  /** Also list one-off (ad-hoc quick) scans; hidden by default. */
  include_ad_hoc?: boolean
  /** Who owns the scan: people's scans (`user`) or the platform's managed scans (`system`). */
  origin?: ScanOrigin
  /** One sort key, `-` for descending (name, created_at, last_run_at, next_run_at, total_runs). */
  sort?: string
  page?: number
  per_page?: number
}

/**
 * Scan configuration list response
 */
export interface ScanConfigListResponse {
  data: ScanConfig[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

/**
 * Scan configuration stats data
 */
export interface ScanConfigStatsData {
  total: number
  active: number
  paused: number
  disabled: number
  by_schedule_type: Record<ScheduleType, number>
  by_scan_type: Record<ScanType, number>
}

/**
 * A scan run. Scan runs are workflow runs; the one run type lives in
 * workflow-types (statuses typed as the API spells them).
 */
export type { ScanRun } from './scan-workflow-types'

/** A target a run did not scan, with the reason. */
export interface RunUncoveredTarget {
  target: string
  reason: string
}

/** One zone's share of a run. */
export interface RunZoneRoute {
  zone_id: string
  zone_name: string
  targets: number
  jobs: number
  /** Jobs waiting for a healthy sensor of the zone. */
  queued_jobs: number
  /** Sensors the jobs were pinned to (null on runs recorded before the server sent an empty list). */
  sensor_ids?: string[] | null
}

export interface RunZoneRouting {
  jobs?: number
  targets_per_job?: number
  unzoned_targets: number
  uncovered_targets: number
  /** Workflow runs: the one zone the run is bound to. */
  zone_id?: string
  /** The zone the scan was restricted to (zone picker), when not Automatic. */
  selected_zone_id?: string
  zones?: RunZoneRoute[]
}

/** GET /scan-runs/{id} `dispatch`: present when the trigger recorded one. */
export interface RunDispatch {
  resolved_targets: number
  excluded_targets: number
  warnings?: string[]
  /** First 100. */
  uncovered_targets?: RunUncoveredTarget[]
  zone_routing?: RunZoneRouting
  sensor_routing?: 'tenant' | 'platform'
  /** What each `*.x` or inventory-mode CIDR target added when the run started (RFC-068). */
  target_expansion?: RunTargetExpansion[]
  /** Targets the run dispatched (absent on runs recorded before skip groups). */
  will_scan?: number
  /** Every other target, grouped by reason, largest first. */
  skipped?: SkipGroup[]
  /** Targets the organization's exclusions left out, with the matching rules (first 50). */
  excluded?: {
    target?: string
    rules?: {
      kind?: string
      id?: string
      pattern?: string
      path_unreadable?: boolean
      resolved_name?: string
      resolved_at?: string
      /** The rule holds another name of the asset. */
      other_name?: 'former' | 'merged' | 'recorded'
    }[]
    cut?: boolean
    removed_addresses?: number
  }[]
}

/**
 * Status counts for overview dashboard
 */
export interface StatusCounts {
  total: number
  queued: number
  pending: number
  running: number
  completed: number
  failed: number
  canceled: number
  timeout: number
}

/**
 * Overview stats for scan management dashboard
 */
export interface ScanManagementOverview {
  scan_runs: StatusCounts
  scans: StatusCounts
  jobs: StatusCounts
}

/** Status of a scan's last run. */
export type ScanLastRunStatus =
  | 'queued'
  | 'pending'
  | 'running'
  | 'completed'
  | 'partial'
  | 'failed'
  | 'canceled'
  | 'timeout'
  | 'blocked'

/**
 * Quality gate evaluation result returned by the backend after a scan run
 * completes if the parent scan was linked to a profile with a quality gate.
 */
export interface QualityGateResult {
  passed: boolean
  reason?: string
  breaches?: Array<{
    metric: string // "critical", "high", "medium", "total"
    limit: number
    actual: number
  }>
  counts?: {
    critical: number
    high: number
    medium: number
    low: number
    info: number
    total: number
  }
}

// ============================================
// SMART FILTERING (Asset-Scanner Compatibility)
// ============================================

/**
 * Skip reason explaining why assets of a certain type were skipped
 */
export interface SkipReason {
  asset_type: string
  count: number
  reason: string
}

/**
 * Result of smart filtering during scan trigger
 * Matches backend FilteringResultResponse
 */
export interface FilteringResult {
  total_assets: number
  scanned_assets: number
  skipped_assets: number
  unclassified_assets: number
  compatibility_percent: number
  scanned_by_type?: Record<string, number>
  skipped_by_type?: Record<string, number>
  skip_reasons?: SkipReason[]
  was_filtered: boolean
  tool_name?: string
  supported_targets?: string[]
}

/**
 * Extended ScanRun with filtering result
 */
export interface ScanRunWithFiltering extends ScanRun {
  filtering_result?: FilteringResult
}
