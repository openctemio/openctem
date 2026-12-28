/**
 * What the page of an AI check shows for its state, and the one thing the
 * reader is led to do. Actions that change the check are offered only when
 * the server lists them for this reader (`actions`).
 */
import type { AICheck, CheckAction, HeldReason } from '../types'

export type CheckScreen =
  'preparing' | 'assign' | 'in_line' | 'working' | 'trial' | 'first_500' | 'report'

const SCREENS: Record<AICheck['state'], CheckScreen> = {
  preparing: 'preparing',
  ready: 'assign',
  in_line: 'in_line',
  trial: 'working',
  review: 'trial',
  running: 'working',
  done: 'report',
  stopped: 'report',
}

const ended = (check: AICheck) => check.state === 'done' || check.state === 'stopped'

export function checkScreen(check: AICheck): CheckScreen {
  if (!ended(check) && check.held === 'first_500') return 'first_500'
  return SCREENS[check.state]
}

export type NoticeAction =
  'open_connection' | 'raise_limit' | 'new_trial' | 'continue' | 'takeover' | 'review'

export interface CheckNotice {
  reason: HeldReason | 'too_many_waiting' | 'outside_hours' | 'unknown'
  since: string | null
  /** It goes on by itself; nobody has to do anything. */
  waits: boolean
  /** When it asks the model again; null: not known, or it does not ask again. */
  next: string | null
  /** Outside its hours: when they begin, in the zone they were set in. */
  opens?: { from: string; zone: string }
  /** It asks the model again from time to time: a person may pause that, or ask now. */
  retries: boolean
  action: NoticeAction | null
}

/** For each stop: what to press, and what the server has to allow for it. */
const HELD: Record<
  HeldReason,
  { waits?: true; retries?: true; action?: NoticeAction; needs?: CheckAction }
> = {
  person: { action: 'continue', needs: 'reactivate' },
  budget: { waits: true },
  model_away: { waits: true, retries: true },
  limit: { action: 'raise_limit', needs: 'change' },
  // A link to the settings page, which checks its own permission. "Try now"
  // stays beside it for when the connection works again.
  provider: { waits: true, retries: true, action: 'open_connection' },
  answers_fail: { action: 'open_connection' },
  not_allowed: { action: 'continue', needs: 'reactivate' },
  no_access: { action: 'takeover', needs: 'claim' },
  connection_changed: { action: 'new_trial', needs: 'reactivate' },
  first_500: { action: 'continue', needs: 'reactivate' },
  // Opening the page does not continue it. An administrator takes it over.
  not_opened: { action: 'continue', needs: 'reactivate' },
}

/** Why the check stands still or is slow; null while it just works or has ended. */
export function checkNotice(check: AICheck): CheckNotice | null {
  if (ended(check)) return null
  const { held, slow, actions = [] } = check
  if (held) {
    const known = Object.hasOwn(HELD, held)
    const rule =
      held === 'not_opened' && !actions.includes('reactivate')
        ? HELD.no_access
        : known
          ? HELD[held]
          : HELD.person
    const allowed = !rule.needs || actions.includes(rule.needs)
    return {
      reason: known ? held : 'unknown',
      since: check.held_since ?? null,
      waits: Boolean(rule.waits),
      next: rule.retries ? (check.tries_again_at ?? null) : null,
      retries: Boolean(rule.retries),
      action: allowed ? (rule.action ?? null) : null,
    }
  }
  if (check.hours_open_at) {
    return {
      reason: 'outside_hours',
      since: null,
      waits: true,
      next: check.hours_open_at,
      opens: check.hours && { from: check.hours.from, zone: check.hours.zone },
      retries: false,
      action: null,
    }
  }
  if (slow) {
    return {
      reason: 'too_many_waiting',
      since: null,
      waits: true,
      next: null,
      retries: false,
      action: 'review',
    }
  }
  return null
}

/** What an AI setting can change about "the AI can never call it a false positive". */
export type MissingSetting = 'data_level' | 'evidence_off'

/**
 * The findings the AI can never call a false positive. `blocked`: that is every
 * finding still to ask, and a setting is why, so a trial tells nothing yet.
 */
export function noFalsePositive(check: AICheck) {
  const rows = (check.estimate?.no_false_positive ?? []).filter((r) => r.findings > 0)
  const { total, left_out, answered } = check.counts
  // The ones whose value is hidden have their answer before the start.
  const toAsk = rows.filter((r) => r.reason !== 'value_hidden')
  const every =
    toAsk.length > 0 && toAsk.reduce((sum, r) => sum + r.findings, 0) >= total - left_out - answered
  const missing = (['data_level', 'evidence_off'] as MissingSetting[]).filter((s) =>
    rows.some((r) => r.reason === s)
  )
  return { rows, every, missing, blocked: rows.length > 0 && every && missing.length > 0 }
}

/** Milliseconds until the next read; 0: no more reads. */
export function pollEvery(check: AICheck | undefined): number {
  if (!check || ended(check)) return 0
  if (check.state === 'preparing') return 2_000
  if (check.held || check.hours_open_at || check.state === 'in_line') return 30_000
  return 5_000
}
