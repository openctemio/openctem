/**
 * How deep a filtered list can be paged. The server refuses a page whose first
 * row is at or past this offset (400 INVALID_FILTER naming `page`: "narrow the
 * filter"); filterspec.DefaultMaxOffset, also in the filter contract's
 * `limits.max_offset`. A pager that counts further offers pages that fail.
 */
export const MAX_LIST_OFFSET = 10_000

/**
 * The rows a pager may reach for a list of `total` rows, and whether more match
 * than it can reach (the footer then says "10,000+" and Last page stays off).
 */
export function reachableRows(total: number): { rows: number; capped: boolean } {
  return total > MAX_LIST_OFFSET
    ? { rows: MAX_LIST_OFFSET, capped: true }
    : { rows: total, capped: false }
}
