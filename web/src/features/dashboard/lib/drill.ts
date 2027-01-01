/**
 * Where a dashboard figure opens: the list built from the same filter the
 * figure is counted with, so the list total equals the figure. One table, so
 * a figure and its list cannot drift apart.
 */
export const DRILL = {
  /**
   * All open findings (`findings_total` is the open count). The count includes
   * informational findings, which the list hides by default, so the link asks
   * for them and the list total equals the figure.
   */
  open: '/findings?state=open&informational=true',
  /** Open P0 findings (executive summary `p0_open`). */
  p0Open: '/findings?state=open&priority_class=P0',
  /** Open P1 findings (`p1_open`). */
  p1Open: '/findings?state=open&priority_class=P1',
  /**
   * Open findings past their SLA (`sla_breached`: overdue or exceeded). The
   * figure counts the work only, so the list leaves informational findings out.
   */
  slaBreached: '/findings?state=open&sla_status=overdue,exceeded&informational=false',
  /** Validation coverage (`/validation/coverage`). */
  validation: '/validation',
} as const
