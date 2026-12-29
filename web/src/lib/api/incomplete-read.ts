/**
 * A walk over a whole list that ended before the list did. Nothing read so far
 * may be shown or saved as the whole list, so the walk throws this instead of
 * returning it.
 */
export class IncompleteReadError extends Error {
  constructor(
    /** Rows read before the page that failed. */
    readonly loaded: number,
    /** Rows the list holds, as the last good page said. */
    readonly total: number,
    /** The API stopped counting at `total`: more match. */
    readonly totalCapped: boolean,
    options: { cause: unknown }
  ) {
    super(`read ${loaded} of ${total}${totalCapped ? '+' : ''} rows`, options)
    this.name = 'IncompleteReadError'
  }
}
