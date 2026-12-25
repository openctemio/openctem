/** How long a check still takes, in words. Unknown is said, never guessed. */
import { checkScreen } from './check-view'
import type { AICheck } from '../types'

type T = (key: string, fallback: string, values?: Record<string, string | number>) => string

const HOUR = 3_600

/** "about 9 hours"; rounded, since the speed changes all the time. */
export function roughTime(t: T, seconds: number | null | undefined): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0)
    return t('aiWork.time.unknown', 'Not known yet')
  if (seconds < 55 * 60) {
    // In steps of five, and never "0 minutes".
    const minutes = Math.max(5, Math.ceil(seconds / 300) * 5)
    return t(
      'aiWork.time.minutes',
      '{count, plural, one {About # minute} other {About # minutes}}',
      {
        count: minutes,
      }
    )
  }
  return t('aiWork.time.hours', '{count, plural, one {About # hour} other {About # hours}}', {
    count: Math.max(1, Math.round(seconds / HOUR)),
  })
}

/** Where the number comes from, and that a check with hours needs longer. */
export function timeDetail(t: T, check: AICheck): string | undefined {
  if (check.time?.seconds_left == null) return undefined
  const basis = {
    last_hour: () => t('aiWork.time.lastHour', 'At the speed of the last hour.'),
    trial: () => t('aiWork.time.trial', 'At the speed of the trial.'),
    earlier_check: () => t('aiWork.time.earlier', 'At the speed of your last AI work.'),
  }
  return [
    check.time.basis && Object.hasOwn(basis, check.time.basis) && basis[check.time.basis](),
    check.hours && t('aiWork.time.working', 'Only the hours in which it works are counted.'),
  ]
    .filter(Boolean)
    .join(' ')
}

/** It asks now: not ended, not in line, not standing still. */
export function isWorking(check: AICheck): boolean {
  return checkScreen(check) === 'working' && !check.held
}

export function timeSentence(t: T, check: AICheck): string {
  const left = t('aiWork.time.left', 'Time left: {time}.', {
    time: roughTime(t, check.time?.seconds_left).toLocaleLowerCase(),
  })
  return [left, timeDetail(t, check)].filter(Boolean).join(' ')
}
