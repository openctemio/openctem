/**
 * The one rule for "past the end date": an end date is a whole UTC day, so a
 * campaign is late from the day after it. Whether the campaign is still open is
 * the caller's to know (each kind has its own statuses).
 */
export function isAfterEndDay(end: string | null | undefined, now = Date.now()): boolean {
  if (!end) return false
  const day = Date.parse(end)
  return Number.isFinite(day) && day + 86_400_000 <= now
}
