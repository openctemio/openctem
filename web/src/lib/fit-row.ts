/**
 * How many items of a one-line row fit in `avail` pixels, keeping room for a
 * "+N" opener when not all of them do. Items keep their order (the caller
 * sorts them by priority) and are never cut: an item that does not fit
 * whole, and everything after it, folds into "+N".
 *
 * Shared by every chip row that folds instead of wrapping (the filter chips
 * row, the asset list's service facts), so they fold by the same rule.
 *
 * @param avail  width of the row
 * @param widths width of each item, in order
 * @param gap    space between two items (and between the last item and "+N")
 * @param more   width kept for the "+N" opener
 * @param alwaysMore the "+N" opener shows even when every item fits (more items
 *        exist than the row was given), so its room is always kept
 * @param minFirst a row whose first item can end in an ellipsis (a label chip)
 *        keeps that item, cut, while `minFirst` px of it fit beside "+N":
 *        "+N" alone only when not even a cut first item fits. 0 (the
 *        default): items are never cut (run marks).
 */
export function foldToFit(
  avail: number,
  widths: number[],
  gap: number,
  more: number,
  alwaysMore = false,
  minFirst = 0
): number {
  const n = widths.length
  const all = widths.reduce((s, w) => s + w, 0) + gap * Math.max(0, n - 1)
  if (!alwaysMore && all <= avail) return n
  let fit = 0
  let used = more
  for (const w of widths) {
    if (used + w + gap > avail) break
    used += w + gap
    fit += 1
  }
  if (fit === 0 && n > 0 && minFirst > 0) {
    // Alone, the first item needs no "+N" beside it.
    if (n === 1 && !alwaysMore) return avail >= Math.min(widths[0], minFirst) ? 1 : 0
    if (avail - more - gap >= Math.min(widths[0], minFirst)) return 1
  }
  return fit
}
