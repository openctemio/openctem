/**
 * The stored open-findings history as a chart series: oldest first, and
 * nothing dated after `now`. A snapshot with a future date (clock skew, an
 * import) put the axis out of order ("Sep 22, Mar 6, Dec 31") and turned the
 * trend's direction around.
 */
export function orderedOpenPoints(
  trend: readonly { date: string; findings_open: number }[],
  now: number = Date.now()
): { date: string; open: number }[] {
  return trend
    .map((p) => ({ date: p.date, open: p.findings_open, at: Date.parse(p.date) }))
    .filter((p) => Number.isFinite(p.at) && p.at <= now)
    .sort((a, b) => a.at - b.at)
    .map(({ date, open }) => ({ date, open }))
}
