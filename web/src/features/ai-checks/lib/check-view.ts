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
  if (!ended(check) && check.held?.reason === 'first_500') return 'first_500'
  return SCREENS[check.state]
}

export type NoticeAction =
  'open_connection' | 'raise_limit' | 'new_trial' | 'continue' | 'takeover' | 'review'

export interface CheckNotice {
  reason: HeldReason | 'too_many_waiting' | 'unknown'
  since: string
  lastTry: string | null
  /** It goes on by itself; nobody has to do anything. */
  waits: boolean
  action: NoticeAction | null
}

/** For each stop: what to press, and what the server has to allow for it. */
const HELD: Record<HeldReason, { waits?: true; action?: NoticeAction; needs?: CheckAction }> = {
  person: { action: 'continue', needs: 'continue' },
  budget: { waits: true },
  model_away: { waits: true },
  limit: { action: 'raise_limit', needs: 'change' },
  // A link to the settings page, which checks its own permission. Continue
  // stays beside it for when the connection works again.
  provider: { action: 'open_connection' },
  answers_fail: { action: 'open_connection' },
  not_allowed: { action: 'continue', needs: 'continue' },
  no_access: { action: 'takeover', needs: 'takeover' },
  connection_changed: { action: 'new_trial', needs: 'continue' },
  first_500: { action: 'continue', needs: 'continue' },
}

/** Why the check stands still or is slow; null while it just works or has ended. */
export function checkNotice(check: AICheck): CheckNotice | null {
  if (ended(check)) return null
  const { held, slow, actions } = check
  if (held) {
    const known = Object.hasOwn(HELD, held.reason)
    const rule = known ? HELD[held.reason] : HELD.person
    const allowed = !rule.needs || actions.includes(rule.needs)
    return {
      reason: known ? held.reason : 'unknown',
      since: held.since,
      lastTry: held.last_try,
      waits: Boolean(rule.waits),
      action: allowed ? (rule.action ?? null) : null,
    }
  }
  if (slow) {
    return {
      reason: slow.reason,
      since: slow.since,
      lastTry: null,
      waits: true,
      action: 'review',
    }
  }
  return null
}

/** Milliseconds until the next read; 0: no more reads. */
export function pollEvery(check: AICheck | undefined): number {
  if (!check || ended(check)) return 0
  if (check.state === 'preparing') return 2_000
  if (check.held || check.state === 'in_line') return 30_000
  return 5_000
}
