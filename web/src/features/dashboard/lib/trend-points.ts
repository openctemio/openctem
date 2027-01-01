export interface OpenPoint {
  date: string
  open: number
  /** Informational findings of the day, where the day keeps them apart. */
  informational?: number
  /** The split was counted later from the finding history, on this day. */
  recountedOn?: string
  /** The first day counted with today's rule, after days counted with an older one. */
  ruleChanged?: boolean
}

type TrendDay = {
  date: string
  findings_open: number
  findings_open_work?: number | null
  recounted?: boolean
  recounted_on?: string
  open_rule_changed?: boolean
}

// An API that keeps the work apart sends the field on every day, null where
// the day was never split.
const keepsWork = (trend: readonly TrendDay[]) =>
  trend.some((p) => p.findings_open_work !== undefined)

/**
 * How many stored days are left out of the series because they were never
 * split: drawing their total on the work line would show a fall that did not
 * happen.
 */
export function unsplitDays(trend: readonly TrendDay[]): number {
  return keepsWork(trend) ? trend.filter((p) => p.findings_open_work == null).length : 0
}

/**
 * The stored open-findings history as a chart series: oldest first, and
 * nothing dated after `now`. A snapshot with a future date (clock skew, an
 * import) put the axis out of order ("Sep 22, Mar 6, Dec 31") and turned the
 * trend's direction around. The main line is the work; informational findings
 * are the rest of the day's count.
 */
export function orderedOpenPoints(
  trend: readonly TrendDay[],
  now: number = Date.now()
): OpenPoint[] {
  const split = keepsWork(trend)
  return trend
    .filter((p) => !split || p.findings_open_work != null)
    .map((p) => ({ day: p, at: Date.parse(p.date) }))
    .filter((p) => Number.isFinite(p.at) && p.at <= now)
    .sort((a, b) => a.at - b.at)
    .map(({ day }) => {
      const point: OpenPoint = { date: day.date, open: day.findings_open }
      if (split) {
        point.open = day.findings_open_work as number
        point.informational = Math.max(day.findings_open - point.open, 0)
      }
      if (day.recounted && day.recounted_on) point.recountedOn = day.recounted_on
      if (day.open_rule_changed === true) point.ruleChanged = true
      return point
    })
}
