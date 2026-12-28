import type { ScanConfig, ScanLastRun } from '@/lib/api/scan-types'
import { toDisplayText } from '@/lib/untrusted-text'
import { enTranslate, type Translate } from './translate'

/**
 * What a scan list row says about a scan: its latest run (the real run
 * state), whether it has a schedule to switch on or off, and what it runs.
 * A scan is a configuration; a run is one execution of it (RFC-046). The
 * configuration's enabled flag only gates its schedule, so it is never shown
 * as if it were a run state.
 */

/**
 * A platform policy owns the scan (continuous coverage, automatic
 * enrichment): it has no owner, cannot be edited, run, scheduled or taken
 * over here, and is listed under the System origin.
 */
export function isManagedScan(config: Pick<ScanConfig, 'managed_by' | 'owner_state'>): boolean {
  return Boolean(config.managed_by) || config.owner_state === 'managed'
}

/** What a managed scan carries, in words ("Automatic coverage"). */
export function managedScanLabel(
  config: Pick<ScanConfig, 'managed_by'>,
  t: Translate = enTranslate
): string {
  return config.managed_by === 'enrichment'
    ? t('scans.trigger.policy.enrichment')
    : t('scans.trigger.policy.coverage')
}

/** A scan has a schedule to switch on or off (not manual-only). */
export function hasSchedule(config: Pick<ScanConfig, 'schedule_type'>): boolean {
  return config.schedule_type !== 'manual'
}

/** Whether the schedule is on: the scan is enabled and not paused. */
export function scheduleOn(config: Pick<ScanConfig, 'status'>): boolean {
  return config.status === 'active'
}

/**
 * The scan's latest run. Older API builds sent only last_run_id/at/status;
 * those are used when last_run is absent. Null when the scan never ran.
 */
export function lastRunOf(
  config: Pick<ScanConfig, 'last_run' | 'last_run_id' | 'last_run_at' | 'last_run_status'>
): ScanLastRun | null {
  if (config.last_run) return config.last_run
  if (config.last_run_id && config.last_run_at && config.last_run_status) {
    return {
      id: config.last_run_id,
      status: config.last_run_status,
      created_at: config.last_run_at,
    }
  }
  return null
}

/** Every task of a live run still queues: no sensor took one yet. */
export function isWaitingForSensor(run: ScanLastRun | null): boolean {
  const ts = run?.task_summary
  return (
    (run?.status === 'running' || run?.status === 'pending') &&
    !!ts &&
    ts.total > 0 &&
    ts.queued === ts.total
  )
}

/** Refusal codes with a translated label; any other code is shown as sent. */
const REFUSAL_CODES = new Set([
  'ALL_TARGETS_EXCLUDED',
  'ALL_TARGETS_UNCONFIRMED',
  'NO_TARGETS',
  'NO_COMPATIBLE_TARGETS',
  'NO_SENSOR_AVAILABLE',
  'NO_SENSOR_FOR_TOOL',
  'NO_RUNNABLE_STEPS',
  'NO_ZONE_COVERAGE',
  'NO_RESOLVING_TARGETS',
  'TARGET_NOT_ONE_VALUE',
  'SCAN_WINDOW_NEVER_OPENS',
  'SCAN_NOT_TRIGGERABLE',
  'SCHEDULED_START_FAILED',
  'WILDCARD_TARGET',
  'TARGET_SELECTOR_UNAVAILABLE',
  'TOOL_DISABLED',
  'TOOL_NOT_FOUND',
  'SENSOR_POLICY_REFUSED',
  'MAX_CONCURRENT_RUNS',
  'RETEST_UNAVAILABLE',
])

/**
 * Where a person fixes what blocked a run, for the codes that have one place
 * to go: the scope (unconfirmed or excluded targets), the sensors, the scan
 * windows, the scanners. Other refusals are explained in the run itself.
 */
const REFUSAL_FIX: Record<string, { href: string; labelKey: string }> = {
  ALL_TARGETS_UNCONFIRMED: { href: '/scope', labelKey: 'scans.fix.scope' },
  ALL_TARGETS_EXCLUDED: { href: '/scope?view=out', labelKey: 'scans.fix.exclusions' },
  NO_SENSOR_AVAILABLE: { href: '/sensors', labelKey: 'scans.fix.sensors' },
  NO_SENSOR_FOR_TOOL: { href: '/sensors', labelKey: 'scans.fix.sensors' },
  NO_RUNNABLE_STEPS: { href: '/settings/scanning/tools', labelKey: 'scans.fix.tools' },
  NO_ZONE_COVERAGE: { href: '/sensors', labelKey: 'scans.fix.sensors' },
  SCAN_WINDOW_NEVER_OPENS: {
    href: '/settings/scanning/scan-windows',
    labelKey: 'scans.fix.windows',
  },
  TOOL_DISABLED: { href: '/settings/scanning/tools', labelKey: 'scans.fix.tools' },
  TOOL_NOT_FOUND: { href: '/settings/scanning/tools', labelKey: 'scans.fix.tools' },
}

/**
 * Why the latest run was blocked, in words a person can act on, and where to
 * fix it: null unless the run is blocked. A code without a translation reads
 * as "refused before it started" (the run has the details).
 */
export function blockedRunHint(
  run: Pick<ScanLastRun, 'status' | 'refusal_code'> | null,
  t: Translate = enTranslate
): { text: string; fix: { href: string; label: string } | null } | null {
  if (!run || run.status !== 'blocked') return null
  const code = run.refusal_code ?? ''
  const text = REFUSAL_CODES.has(code)
    ? t(`scans.refusal.${code}`)
    : t('scans.history.blockedGeneric')
  const fix = REFUSAL_FIX[code]
  return { text, fix: fix ? { href: fix.href, label: t(fix.labelKey) } : null }
}

/**
 * Why a run was refused or failed, in the reader's language: the catalog's
 * words for a known refusal code. The server's message is English, so it is
 * added only for an English reader (it names the steps and tools involved),
 * or shown alone when there is no known code to word it from (a sensor's or
 * a tool's own text). Every run list, sheet and hover text uses this.
 */
export function runMessage(
  run: { refusal_code?: string; error_message?: string } | null | undefined,
  t: Translate = enTranslate,
  locale: string = 'en'
): string | undefined {
  if (!run) return undefined
  const code = run.refusal_code ?? ''
  const label = code ? (REFUSAL_CODES.has(code) ? t(`scans.refusal.${code}`) : code) : ''
  const message = runExtraMessage(run, t, locale) ?? ''
  if (label && message) return `${label}: ${message}`
  return label || message || undefined
}

/** The translated reason of a refusal code, or undefined for any other code. */
export function runRefusalReason(
  run: { refusal_code?: string } | null | undefined,
  t: Translate = enTranslate
): string | undefined {
  const code = run?.refusal_code ?? ''
  return REFUSAL_CODES.has(code) ? t(`scans.refusal.${code}`) : undefined
}

/** Words too common to tell a restatement from new information. */
const FILLER = new Set([
  'a',
  'an',
  'the',
  'of',
  'is',
  'are',
  'by',
  'to',
  'in',
  'for',
  'and',
  'this',
  'that',
  'it',
  'be',
  'your',
])

/** The words of a sentence, lower-cased, without filler. */
function contentWords(text: string): string[] {
  return (text.toLowerCase().match(/[a-z0-9]+/g) ?? []).filter((w) => !FILLER.has(w))
}

/**
 * Whether a server message only says again what the translated reason says:
 * at least 70% of the reason's words are in it, and it adds at most three
 * words of its own (a scan name, "nothing to scan"). A message that names
 * steps, tools or counts adds more than that and is kept.
 */
export function restatesReason(message: string, reason: string): boolean {
  const have = new Set(contentWords(message))
  const want = contentWords(reason)
  if (want.length === 0) return false
  if (want.filter((w) => have.has(w)).length / want.length < 0.7) return false
  const extra = [...have].filter((w) => !want.includes(w))
  return extra.length <= 3
}

/**
 * The server's message, when it adds something to the reason shown: not for a
 * known code in a non-English locale (the message is English), and not when it
 * only restates the translated reason. Control and direction characters are
 * shown as escapes, never applied (the message can carry sensor or tool text).
 */
export function runExtraMessage(
  run: { refusal_code?: string; error_message?: string } | null | undefined,
  t: Translate = enTranslate,
  locale: string = 'en'
): string | undefined {
  if (!run) return undefined
  const message = toDisplayText(run.error_message?.trim() ?? '')
  if (message === '') return undefined
  const reason = runRefusalReason(run, t)
  if (reason === undefined) return message
  if (!locale.toLowerCase().startsWith('en')) return undefined
  return restatesReason(message, reason) ? undefined : message
}

/** One line on why a blocked or failed run ended, for hover text. */
export function lastRunReason(
  run: ScanLastRun | null,
  t: Translate = enTranslate,
  locale: string = 'en'
): string | undefined {
  return runMessage(run, t, locale)
}

/**
 * What the scan runs, for the Type column: the workflow's name, or the
 * scanner of a single check. `kind` says which.
 */
export function scanTypeLabel(
  config: Pick<ScanConfig, 'scan_type' | 'scan_workflow_name' | 'scanner_name'>,
  t: Translate = enTranslate
): { label: string; kind: 'workflow' | 'single' } {
  if (config.scan_type === 'workflow') {
    return {
      label: config.scan_workflow_name?.trim() || t('scans.scanType.workflow'),
      kind: 'workflow',
    }
  }
  return { label: config.scanner_name?.trim() || t('scans.scanType.single'), kind: 'single' }
}
