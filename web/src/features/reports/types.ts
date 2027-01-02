/**
 * Report feature types. Mirrors the backend report-schedule + executive-summary
 * contracts. See:
 *   server/internal/infra/http/handler/report_schedule_handler.go
 *   server/internal/app/module/dashboard.go (ExecutiveSummary)
 */

import type { OpenFigures } from '@/features/dashboard/hooks/use-ctem-dashboard'

export interface Recipient {
  email: string
  name?: string
}

/** Report types the scheduler can actually render (reportschedule.validReportTypes). */
export type ReportType = 'executive_summary' | 'summary' | 'findings'

/**
 * Delivery format. The scheduler renders a finding-summary HTML digest and
 * emails it to recipients — HTML is the only format actually produced today.
 */
export type ReportFormat = 'html'

export interface ReportSchedule {
  id: string
  name: string
  report_type: string
  format: string
  cron_expression: string
  timezone: string
  recipients: Recipient[]
  delivery_channel: string
  is_active: boolean
  last_run_at?: string | null
  last_status?: string
  next_run_at?: string | null
  run_count: number
  created_at: string
  /** Creator's user id; absent for a schedule without a recorded creator. */
  created_by?: string
  /** Creator's display name (never an email). */
  created_by_name?: string
  /**
   * Whether the caller may pause, resume or delete this schedule: its
   * creator, or a holder of reports:manage. `recipients` is empty otherwise.
   */
  can_manage: boolean
  recipient_count: number
}

export interface ReportSchedulesResponse {
  data: ReportSchedule[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface CreateReportScheduleInput {
  name: string
  report_type: ReportType
  format: ReportFormat
  cron_expression: string
  timezone: string
  recipients: Recipient[]
  options?: Record<string, unknown>
}

/** Executive summary metrics (dashboard.ExecutiveSummary). */
export interface ExecutiveSummary {
  period: string
  risk_score_current: number | null
  risk_score_change: number | null
  /** Work and informational together. Shown only when `open` is missing. */
  findings_total: number
  /** The open findings block; older API builds omit it. */
  open?: OpenFigures
  /** Open now minus open when the period began. Null when it cannot be told. */
  open_change?: number | null
  findings_resolved_period: number
  findings_new_period: number
  p0_open: number
  p0_resolved_period: number
  p1_open: number
  p1_resolved_period: number
  sla_compliance_pct: number | null
  sla_breached: number
  mttr_critical_hours: number | null
  mttr_high_hours: number | null
  crown_jewels_at_risk: number
  crown_jewels_designated?: number
  regression_count: number
  regression_rate_pct: number | null
}
