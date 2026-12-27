/**
 * The dashboard statistics name the parts the server could not read
 * (`unavailable`). A figure of such a part is not a count: it shows an error
 * with Retry, never its zero.
 */

/** True when the server could not read this part of the statistics. */
export function isPartUnavailable(
  stats: { unavailable?: string[] } | undefined,
  part: string
): boolean {
  return !!stats?.unavailable?.includes(part)
}
