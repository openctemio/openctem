import type { LucideIcon } from 'lucide-react'
import { AlertTriangle, Clock, CheckCircle2 } from 'lucide-react'
import { SLA_STATE_CLASS } from '@/lib/sla-colors'
import { SLA_STATUS_LABELS, type SLAStatus } from '@/features/repositories/types/repository.types'

/**
 * SLA helpers shared by the breach board and the findings SLA column.
 *
 * Status vocabulary is the backend's (vulnerability value_objects.go):
 * on_track | warning | overdue | exceeded | not_applicable.
 */

/** Statuses considered an active SLA breach (past deadline). */
export const BREACH_STATUSES: SLAStatus[] = ['overdue', 'exceeded']

/**
 * Icon per SLA status — single-sourced alongside SLA_STATE_CLASS /
 * SLA_STATUS_LABELS so every SLA badge (findings list, breach board, finding
 * header) reads the SAME color, label and icon for a given backend status and
 * cannot drift. Breach states are never green.
 */
export const SLA_STATUS_ICONS: Record<SLAStatus, LucideIcon> = {
  on_track: CheckCircle2,
  warning: Clock,
  overdue: AlertTriangle,
  exceeded: AlertTriangle,
  not_applicable: Clock,
}

export interface SlaBadgeMeta {
  label: string
  className: string
  Icon: LucideIcon
}

/**
 * Resolve the badge presentation (label + colors + icon) for a raw backend
 * `sla_status` string. Returns null when nothing should be rendered —
 * not_applicable, missing, or an unrecognised value — so an unknown status is
 * never mislabelled (the old finding-header defaulted every unmatched value to
 * a reassuring green "Breached").
 */
export function slaBadgeMeta(status?: string | null): SlaBadgeMeta | null {
  if (!status || status === 'not_applicable' || !(status in SLA_STATE_CLASS)) return null
  const key = status as SLAStatus
  return {
    label: SLA_STATUS_LABELS[key],
    className: SLA_STATE_CLASS[key],
    Icon: SLA_STATUS_ICONS[key],
  }
}

/** Order used when rendering the board columns / grouped counts (worst first). */
export const SLA_BOARD_ORDER: SLAStatus[] = ['exceeded', 'overdue', 'warning', 'on_track']

export function isBreach(status?: string | null): boolean {
  return status === 'overdue' || status === 'exceeded'
}

/**
 * Calendar days between today and an SLA deadline, in the viewer's own
 * calendar (the one the date beside it is written in): a deadline at 02:05
 * tomorrow is one day away at any hour of today. Negative = days past.
 * Returns null when the deadline is missing/invalid.
 */
export function daysUntil(deadline?: string | null): number | null {
  if (!deadline) return null
  const d = new Date(deadline)
  if (isNaN(d.getTime())) return null
  const now = new Date()
  // UTC of the local calendar date: a day of 23 or 25 hours still counts as one.
  const day = (x: Date) => Date.UTC(x.getFullYear(), x.getMonth(), x.getDate())
  return Math.round((day(d) - day(now)) / 86_400_000)
}

/** Whether an SLA deadline lies in the past, to the minute it fell. */
export function isPastDeadline(deadline: string): boolean {
  return new Date(deadline).getTime() < Date.now()
}

/**
 * The time left to an SLA deadline, or past it: whole hours under two days
 * (a deadline this close is counted in hours), whole days beyond. Null when
 * the deadline is missing or invalid.
 */
export interface SlaCountdown {
  overdue: boolean
  unit: 'hours' | 'days'
  count: number
}

export function slaCountdown(deadline?: string | null, now = Date.now()): SlaCountdown | null {
  if (!deadline) return null
  const at = new Date(deadline).getTime()
  if (isNaN(at)) return null
  const ms = at - now
  const overdue = ms < 0
  const hours = Math.abs(ms) / 3_600_000
  if (hours < 48) return { overdue, unit: 'hours', count: Math.max(1, Math.floor(hours)) }
  return { overdue, unit: 'days', count: Math.floor(hours / 24) }
}

/** The largest count an SLA countdown shows; more reads "999+". */
export const SLA_COUNT_MAX = 999

/** The count an SLA countdown shows: the number, or "999+" above the cap. */
export function slaCountLabel(count: number): string {
  return count > SLA_COUNT_MAX ? `${SLA_COUNT_MAX}+` : String(count)
}

export interface AgingBucket {
  label: string
  /** inclusive lower bound of days-overdue */
  min: number
  /** inclusive upper bound of days-overdue, or null for open-ended */
  max: number | null
}

/** Aging buckets for breached findings, keyed on days past the SLA deadline. */
export const AGING_BUCKETS: AgingBucket[] = [
  { label: '1-7 days', min: 1, max: 7 },
  { label: '8-30 days', min: 8, max: 30 },
  { label: '31-90 days', min: 31, max: 90 },
  { label: '90+ days', min: 91, max: null },
]

/** Which aging bucket a breached finding falls in, by its deadline. Null if not overdue. */
export function agingBucketFor(deadline?: string | null): AgingBucket | null {
  const days = daysUntil(deadline)
  if (days === null || new Date(deadline!).getTime() >= Date.now()) return null
  const overdue = Math.max(1, Math.abs(days))
  return AGING_BUCKETS.find((b) => overdue >= b.min && (b.max === null || overdue <= b.max)) ?? null
}
