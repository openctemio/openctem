/**
 * The reason typed to unlock the console session, kept in memory only while
 * that unlock lasts, so a change made under it can start from the same words.
 */
let held: { reason: string; until: number } | null = null

export function rememberUnlockReason(reason: string, elevatedUntil: string | undefined) {
  const until = elevatedUntil ? Date.parse(elevatedUntil) : NaN
  held = Number.isNaN(until) ? null : { reason: reason.trim(), until }
}

export function forgetUnlockReason() {
  held = null
}

/**
 * The reason of the unlock the session is in now, or '' when the session is not
 * elevated or was unlocked somewhere else (another tab, another end time).
 */
export function unlockReasonFor(elevatedUntil: string | undefined): string {
  if (!held || !elevatedUntil || held.until <= Date.now()) return ''
  // The database keeps the end time less precisely than the unlock answered it.
  return Math.abs(Date.parse(elevatedUntil) - held.until) < 1000 ? held.reason : ''
}
