/**
 * The end of an account lockout, in the person's own time. The API sends it
 * (details.params.until, RFC 3339) only where the lock is already known to the
 * person: a signed-in session, or a sign-in whose password was right. Every
 * place that words ACCOUNT_LOCKED uses this, so the sentence is the same in
 * the sign-in second-factor step and in the signed-in dialogs.
 */

import { formatDateTime, formatTime } from '@/lib/app-locale'

/** The dictionary key of the lockout sentence with its end time. */
export const LOCKED_UNTIL_KEY = 'errors.lockedUntil'

/** "08:38" today, else a short date and time; undefined for no or a bad value. */
export function formatLockedUntil(
  iso: string | undefined | null,
  now = new Date()
): string | undefined {
  if (!iso) return undefined
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return undefined
  const sameDay = at.toDateString() === now.toDateString()
  // In the reader's language (app-locale), like every other date and time.
  return sameDay
    ? formatTime(at, { hour: '2-digit', minute: '2-digit' })
    : formatDateTime(at, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

/** The message variables for a lockout end, or undefined when there is none. */
export function lockedUntilVars(iso: string | undefined | null): { until: string } | undefined {
  const until = formatLockedUntil(iso)
  return until ? { until } : undefined
}
