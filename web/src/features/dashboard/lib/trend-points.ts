export interface OpenPoint {
  date: string
  open: number
  /** The first day counted with today's rule, after days counted with an older one. */
  ruleChanged?: boolean
}

/**
 * The stored open-findings history as a chart series: oldest first, and
 * nothing dated after `now`. A snapshot with a future date (clock skew, an
 * import) put the axis out of order ("Sep 22, Mar 6, Dec 31") and turned the
 * trend's direction around.
 */
export function orderedOpenPoints(
  trend: readonly { date: string; findings_open: number; open_rule_changed?: boolean }[],
  now: number = Date.now()
): OpenPoint[] {
  return trend
    .map((p) => ({
      date: p.date,
      open: p.findings_open,
      ruleChanged: p.open_rule_changed === true,
      at: Date.parse(p.date),
    }))
    .filter((p) => Number.isFinite(p.at) && p.at <= now)
    .sort((a, b) => a.at - b.at)
    .map(({ date, open, ruleChanged }) =>
      ruleChanged ? { date, open, ruleChanged } : { date, open }
    )
}
