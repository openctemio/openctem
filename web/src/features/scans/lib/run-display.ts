import type { ScanRun } from '@/lib/api/scan-types'
import type { ScanRunListFilters } from '@/lib/api/scan-workflow-types'
import { formatPercent } from '@/lib/format-metric'
import { formatScanDuration, scanSuccessRate } from './format'
import { MIN_RUNS_FOR_RATE } from './run-history'
import { enTranslate, type Translate } from './translate'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const IN_PROGRESS = new Set(['pending', 'queued', 'running'])

/** A run that has not finished yet (and can still be cancelled). */
export function isRunInProgress(run: { status: string }): boolean {
  return IN_PROGRESS.has(run.status)
}

/**
 * Who started a run, for the Trigger column. `triggered_by` is free text: a
 * user id for a manual trigger, otherwise "system", a schedule or a webhook
 * name. A user id is shown as the user's name (the API sends it as
 * `triggered_by_name`), never as a raw id; an id the API could not name
 * (a deleted user) reads "Unknown user".
 */
/** What started a run that no person started, in words. */
const TRIGGER_TYPES = new Set([
  'automation',
  'schedule',
  'api',
  'webhook',
  'asset_discovery',
  'system',
])

/**
 * The kind of trigger that started a run (the Trigger column's first line):
 * "Manual", "Schedule", ... in the page's language. A type this build does not
 * know is shown as sent.
 */
export function runTriggerTypeLabel(type: string | undefined, t: Translate = enTranslate): string {
  if (!type) return ''
  if (type === 'manual') return t('scans.trigger.manual', 'Manual')
  // The workflow trigger and the run trigger name the same event two ways.
  if (type === 'on_asset_discovery') return t('scans.trigger.asset_discovery')
  return TRIGGER_TYPES.has(type) ? t(`scans.trigger.${type}`) : type
}

/**
 * What a platform policy that started a run is called ("Automatic
 * coverage"); a policy this build does not know reads "Automatic".
 */
export function policyTriggerLabel(id: string | undefined, t: Translate = enTranslate): string {
  return id === 'coverage' || id === 'enrichment'
    ? t(`scans.trigger.policy.${id}`)
    : t('scans.trigger.policy.other')
}

export function runTriggeredByLabel(
  run: Pick<ScanRun, 'triggered_by' | 'triggered_by_name' | 'trigger'>,
  t: Translate = enTranslate
): string | null {
  const trigger = run.trigger
  if (trigger) {
    if (trigger.type === 'user') return trigger.label || t('scans.trigger.unknownUser')
    if (trigger.type === 'policy') return policyTriggerLabel(trigger.id, t)
    if (TRIGGER_TYPES.has(trigger.type)) return t(`scans.trigger.${trigger.type}`)
  }
  if (run.triggered_by_name) return run.triggered_by_name
  if (!run.triggered_by) return null
  return UUID.test(run.triggered_by) ? t('scans.trigger.unknownUser') : run.triggered_by
}

function isRunCanceled(run: { status: string }): boolean {
  return run.status === 'canceled' || run.status === 'cancelled'
}

/** The scan's run counters, as the API sends them. */
export interface ScanRunCounters {
  total_runs: number
  successful_runs: number
  failed_runs: number
  partial_runs?: number
  blocked_runs?: number
}

/** The counters of a scan, counted from its runs the way the API counts them. */
function countRuns(runs: { status: string }[]): Required<ScanRunCounters> {
  const n = (...statuses: string[]) => runs.filter((r) => statuses.includes(r.status)).length
  return {
    total_runs: runs.length,
    successful_runs: n('completed'),
    failed_runs: n('failed', 'timeout'),
    partial_runs: n('partial'),
    blocked_runs: n('blocked'),
  }
}

/**
 * The run counts of a scan. They always add up to the total. The scan's
 * counters are recomputed from its runs by the API and do not name the runs in
 * progress and the canceled ones: inProgress and canceled count those among
 * the latest runs, and `other` is the remainder, older runs whose state this
 * page has not seen. When every run of the scan is at hand, the runs
 * themselves are counted. successRate is scanSuccessRate (null before any run
 * settled), the same number the scan list shows.
 */
export function scanRunCounts(
  config: ScanRunCounters,
  recentRuns: { status: string }[]
): {
  total: number
  inProgress: number
  successful: number
  partial: number
  failed: number
  blocked: number
  canceled: number
  other: number
  successRate: number | null
} {
  const all = recentRuns.length > 0 && recentRuns.length >= config.total_runs
  const c = all ? countRuns(recentRuns) : config
  const partial = c.partial_runs ?? 0
  const blocked = c.blocked_runs ?? 0
  const unnamed = Math.max(0, c.total_runs - c.successful_runs - c.failed_runs - partial - blocked)
  const inProgress = Math.min(recentRuns.filter(isRunInProgress).length, unnamed)
  const canceled = Math.min(recentRuns.filter(isRunCanceled).length, unnamed - inProgress)
  return {
    total: c.total_runs,
    inProgress,
    successful: c.successful_runs,
    partial,
    failed: c.failed_runs,
    blocked,
    canceled,
    other: unnamed - inProgress - canceled,
    successRate: scanSuccessRate(c),
  }
}

/**
 * The success rate in words, for the scan page and its side panel alike: the
 * rate, or why there is none yet. "No runs" is said only of a scan that never
 * ran.
 */
export function successRateStat(
  counts: { total: number; successRate: number | null },
  t: Translate = enTranslate
): { value: string; caption?: string } {
  if (counts.total === 0) return { value: t('scans.sheet.noRuns') }
  if (counts.successRate === null)
    return {
      value: t('scanDetail.fact.rateNotYet'),
      caption: t('scanDetail.fact.rateTooFew', undefined, { count: MIN_RUNS_FOR_RATE }),
    }
  return { value: formatPercent(counts.successRate), caption: t('scanDetail.fact.rateNote') }
}

/** Task counts as the runs page reads them (GET /scan-runs). */
export interface TaskCounts {
  total?: number
  queued?: number
  running?: number
  completed?: number
  failed?: number
  canceled?: number
}

/**
 * Progress of a run in tasks (RFC-046: a run is cut into tasks, one per
 * dispatched command): "3/5 tasks" with the counts still worth a glance.
 * Null when the API sent no task summary (a run that dispatched nothing, or
 * an API without it), so the caller can fall back to steps.
 */
export function runTaskProgress(
  summary?: TaskCounts | null,
  t: Translate = enTranslate
): {
  label: string
  details: { key: 'running' | 'queued' | 'failed' | 'canceled'; count: number }[]
} | null {
  if (!summary || !summary.total || summary.total <= 0) return null
  const details = (['running', 'queued', 'failed', 'canceled'] as const)
    .map((key) => ({ key, count: summary[key] ?? 0 }))
    .filter((d) => d.count > 0)
  return {
    label: t('scans.run.tasksProgress', undefined, {
      done: summary.completed ?? 0,
      total: summary.total,
    }),
    details,
  }
}

/**
 * Elapsed time of a run or task in ms: start to completion, or start to `now`
 * while it is still going. Undefined before it started or when the
 * timestamps make no sense (completion before start).
 */
export function elapsedMs(
  item: { started_at?: string | null; completed_at?: string | null },
  now: number = Date.now()
): number | undefined {
  if (!item.started_at) return undefined
  const start = Date.parse(item.started_at)
  const end = item.completed_at ? Date.parse(item.completed_at) : now
  const ms = end - start
  return Number.isFinite(ms) && ms >= 0 ? ms : undefined
}

/**
 * A run's deadline for display: "in 23m 10s" (or "passed") while the run is
 * open, the reason it is set (which policy), and the deadline time. Null when
 * the run has no deadline (not started, or started before deadlines).
 */
export function runDeadline(
  run: { status: string; deadline_at?: string | null; deadline_reason?: string | null },
  t: Translate = enTranslate,
  now: number = Date.now()
): { relative: string | null; reason: string; at: string } | null {
  if (!run.deadline_at) return null
  const at = Date.parse(run.deadline_at)
  if (!Number.isFinite(at)) return null
  let relative: string | null = null
  if (isRunInProgress(run)) {
    const left = at - now
    relative =
      left > 0
        ? t('scans.runDetail.deadlineIn', undefined, {
            duration: formatScanDuration(left) || '<1s',
          })
        : t('scans.runDetail.deadlinePassed')
  }
  const key = (
    ['scan_max_duration', 'workflow_max_duration', 'platform_cap', 'work_estimate'] as const
  ).find((k) => k === run.deadline_reason)
  const reason = t(`scans.runDetail.deadlineReason.${key ?? 'legacy'}`)
  return { relative, reason, at: run.deadline_at }
}

/** How often an open run refreshes: every 5 s while it is live, never once settled. */
export const LIVE_RUN_REFRESH_MS = 5000

export function runRefreshInterval(run?: { status: string } | null): number {
  return run && isRunInProgress(run) ? LIVE_RUN_REFRESH_MS : 0
}

/**
 * How often a list of runs refreshes: `liveMs` while one of them is in
 * progress, the slow `idleMs` otherwise (it only has to notice a run that a
 * schedule or another person starts). A function of the data, for SWR's
 * `refreshInterval`.
 */
export function runListRefreshInterval(
  liveMs: number,
  idleMs: number,
  /** True while the live runs' run:{id} notices arrive: no fast polling then. */
  realtime = false
) {
  return (page?: { data?: Array<{ status: string }> } | null): number =>
    page?.data?.some(isRunInProgress) && !realtime ? liveMs : idleMs
}

/** The ids of the runs of a list that are in progress (their channels to watch). */
export function liveRunIds(runs: Array<{ id: string; status: string }> | undefined): string[] {
  return (runs ?? []).filter(isRunInProgress).map((r) => r.id)
}

/** A list idle for this long refreshes at most this often. */
export const IDLE_RUN_LIST_REFRESH_MS = 120_000

/** The run kinds a person filters by (system runs are housekeeping: hidden). */
export const RUN_KIND_FILTERS = [
  { value: 'all' },
  { value: 'scan' },
  { value: 'quick' },
  { value: 'retest' },
] as const

/**
 * Who started the runs the list shows. People's runs are the default: the
 * runs the platform starts on its own (continuous coverage) outnumber them
 * by far. "System" lists only those, "All" both; the filter changes the view
 * only, every run stays listed and exportable.
 */
export const RUN_ORIGIN_FILTERS = [
  { value: 'user' },
  { value: 'system' },
  { value: 'all' },
] as const

export type RunOriginFilterValue = (typeof RUN_ORIGIN_FILTERS)[number]['value']

/** The default origin of the run list: runs started by people. */
export const DEFAULT_RUN_ORIGIN: RunOriginFilterValue = 'user'

/** The list query a kind filter value stands for ("All kinds": no kind). */
export function runKindQuery(value: string): Pick<ScanRunListFilters, 'kind'> {
  switch (value) {
    case 'all':
    case '':
      return {}
    default:
      return { kind: value }
  }
}

/** The list query an origin filter value stands for ("All": no origin). */
export function runOriginQuery(value: string): Pick<ScanRunListFilters, 'origin'> {
  switch (value) {
    case 'user':
    case 'system':
      return { origin: value }
    default:
      return {}
  }
}

/** The platform policy that owns a run's scan, in words (null for a person's scan). */
export function runManagedLabel(
  managedBy: string | null | undefined,
  t: Translate = enTranslate
): string | null {
  if (!managedBy) return null
  switch (managedBy) {
    case 'coverage':
      return t('scans.runs.managedCoverage')
    case 'enrichment':
      return t('scans.runs.managedEnrichment')
    default:
      return t('scans.runs.managedPlatform')
  }
}

const RUN_KINDS = new Set(['scan', 'quick', 'retest', 'validation', 'test', 'connector', 'system'])

/** A run kind in words; a run from before kinds existed is a scan. */
export function runKindLabel(kind?: string | null, t: Translate = enTranslate): string {
  const k = kind || 'scan'
  return RUN_KINDS.has(k) ? t(`scans.runKind.${k}`) : t('scans.runKind.run')
}

/** The finding a run is about (a retest), when it names one. */
export function runSubjectFindingId(run: { subject?: Record<string, unknown> }): string | null {
  const id = run.subject?.finding_id
  return typeof id === 'string' && id !== '' ? id : null
}

/** The Runs page with one run open (a retest's "View run"). */
export function runHref(runId: string): string {
  return `/scans/runs?run=${encodeURIComponent(runId)}`
}

/**
 * The note of a run's targets that did not scan because of the targets
 * themselves ("3 unreachable · 1 skipped"), or null when there are none.
 * They never change the run's status.
 */
export function runTargetNote(
  run: Pick<
    ScanRun,
    'unreachable_target_count' | 'skipped_target_count' | 'no_longer_resolve_count'
  >,
  t: Translate = enTranslate
): string | null {
  const parts: string[] = []
  const unreachable = run.unreachable_target_count ?? 0
  const gone = Math.min(run.no_longer_resolve_count ?? 0, run.skipped_target_count ?? 0)
  const skipped = (run.skipped_target_count ?? 0) - gone
  if (unreachable > 0) parts.push(t('scans.outcome.unreachable', undefined, { count: unreachable }))
  if (skipped > 0) parts.push(t('scans.outcome.skipped', undefined, { count: skipped }))
  if (gone > 0) parts.push(t('scans.outcome.noLongerResolve', undefined, { count: gone }))
  return parts.length > 0 ? parts.join(', ') : null
}

/** Reason codes of an inconclusive or exposed-elsewhere result with their own wording. */
const RESULT_CODES = new Set([
  'endpoint_mismatch',
  'matched_elsewhere',
  'no_endpoint_proof',
  'unreachable',
  'blocked',
  'auth_changed',
  'server_error',
  'template_changed',
  'seen_after_check',
  'network_path',
  'no_result',
  'error',
  'template_not_found',
  'excluded_by_policy',
  'no_verdict',
  'not_sent',
  'check_uncalibrated',
])

/**
 * What a run's result means in plain words and what to do about it. A code
 * this build has no wording for reads as the generic inconclusive text for
 * its kind, never as the raw code.
 */
export function runResultHelp(
  result: { kind?: string; code?: string },
  t: Translate = enTranslate
): { headline: string; text: string; fix: string } {
  const exposed = result.kind === 'still_exposed_elsewhere'
  const code = result.code && RESULT_CODES.has(result.code) ? result.code : ''
  const base = code
    ? `scans.result.${code}`
    : exposed
      ? 'scans.result.matched_elsewhere'
      : 'scans.result.unknown'
  return {
    headline: exposed ? t('scans.result.exposedElsewhere') : t('scans.result.inconclusive'),
    text: t(`${base}.text`),
    fix: t(`${base}.fix`),
  }
}
