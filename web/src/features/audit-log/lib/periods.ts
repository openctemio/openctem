/** Periods the audit log can be narrowed to, newest events first. */
export const PERIODS = { '24h': 1, '7d': 7, '30d': 30 } as const
export type AuditPeriod = keyof typeof PERIODS

/** The start of a period ending at `end`, cut to the minute (a stable request key). */
export function periodSince(period: AuditPeriod, end: number): string {
  const start = new Date(end - PERIODS[period] * 86_400_000)
  start.setUTCSeconds(0, 0)
  return start.toISOString()
}
