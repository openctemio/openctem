/**
 * The one test for "is this a real point in time?", used by every shared date
 * and relative-time formatter.
 *
 * A missing time can reach the page as a value that parses: a Go zero time
 * (`0001-01-01T00:00:00Z`), the Unix epoch (`1970-01-01...`, also a `0` or a
 * seconds value read as milliseconds) or an unparseable string. Formatted, it
 * reads "almost 57 years ago" or "Jan 1, 1970". Nothing this product records
 * happened before 1971, so any time before that is "not recorded" and the
 * caller renders its empty value (EmptyCell in tables).
 */
export const EARLIEST_KNOWN_TIME_MS = Date.UTC(1971, 0, 1)

export type DateLike = string | number | Date | null | undefined

/** The value as a Date when it is a real time; null when missing, invalid, zero or epoch. */
export function toKnownDate(value: DateLike): Date | null {
  if (value === null || value === undefined || value === '') return null
  const d = value instanceof Date ? value : new Date(value)
  const ms = d.getTime()
  if (Number.isNaN(ms) || ms < EARLIEST_KNOWN_TIME_MS) return null
  return d
}
