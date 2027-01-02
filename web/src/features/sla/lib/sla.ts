import type { LucideIcon } from 'lucide-react'
import { AlertTriangle, Clock, CheckCircle2 } from 'lucide-react'
import type { Translate } from '@/lib/server-text'
import { getOrgTimeZone } from './org-time-zone'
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
 * The time left to an SLA deadline, or past it: whole hours under two days
 * (a deadline this close is counted in hours), calendar days of the
 * organization's time zone beyond. Null when
 * the deadline is missing or invalid. This is the one rule for the days of a
 * deadline: a list, a finding's page and an answer show the same number.
 */
export interface SlaCountdown {
  overdue: boolean
  unit: 'hours' | 'days'
  count: number
}

export function slaCountdown(
  deadline?: string | null,
  now = Date.now(),
  timeZone = getOrgTimeZone()
): SlaCountdown | null {
  if (!deadline) return null
  const at = new Date(deadline).getTime()
  if (isNaN(at)) return null
  const ms = at - now
  const overdue = ms < 0
  const hours = Math.abs(ms) / 3_600_000
  if (hours < 48) return { overdue, unit: 'hours', count: Math.max(1, Math.floor(hours)) }
  const count = timeZone
    ? Math.abs(calendarDay(at, timeZone) - calendarDay(now, timeZone))
    : Math.floor(hours / 24)
  return { overdue, unit: 'days', count }
}

/** The day an instant falls on in a time zone, as a number of days. */
function calendarDay(instant: number, timeZone: string): number {
  const date = new Intl.DateTimeFormat('en-CA', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(instant)
  return Math.round(Date.parse(`${date}T00:00:00Z`) / 86_400_000)
}

/** The largest count an SLA countdown shows; more reads "999+". */
export const SLA_COUNT_MAX = 999

/**
 * The time left or past due in words ("In 14 days", "2 days overdue"). Every
 * place that tells a deadline in one line uses it, so a finding reads the same
 * in a list and in an answer. Whole words, never "d" or "h"; a count above the
 * cap reads "999+" from its own text.
 */
export function slaCountdownText(c: SlaCountdown, t: Translate): string {
  return t(
    `findings.slaDue.${c.overdue ? 'overdue' : 'left'}${c.unit === 'hours' ? 'Hours' : 'Days'}${c.count > SLA_COUNT_MAX ? 'Max' : ''}`,
    undefined,
    { count: c.count }
  )
}

/** The count an SLA countdown shows: the number, or "999+" above the cap. */
export function slaCountLabel(count: number): string {
  return count > SLA_COUNT_MAX ? `${SLA_COUNT_MAX}+` : String(count)
}
