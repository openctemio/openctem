/**
 * CTEM dashboard data hooks.
 *
 * SWR hooks for the action-first main dashboard. Every key is tenant-scoped so
 * switching tenants can't leak a cached response (the URL alone is identical;
 * tenant scope rides the JWT). Each hook degrades gracefully — a 403/empty
 * response surfaces as `data: undefined` and the card renders its empty state.
 */

'use client'

import useSWR, { type SWRConfiguration } from 'swr'
import { get } from '@/lib/api/client'
import { usePermissions, Permission } from '@/lib/permissions'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import type { PriorityClass } from '@/features/findings/types/finding.types'
import type { ApiResponse } from '@/lib/api/generated'

// ============================================
// TYPES
// ============================================

/** A scoring model or settings change shown on a trend (API: scoring-versions.md). */
export interface ScoringChangeMarker {
  date: string
  kind: 'asset_risk' | 'finding_priority'
  source: 'platform_model' | 'risk_settings' | 'priority_rules' | 'sla_policy' | 'control_rule'
  summary: string
}

export interface RiskTrendPoint {
  date: string
  risk_score_avg: number
  findings_open: number
  /** Null on a day when no open finding had a deadline. */
  sla_compliance_pct: number | null
  p0_open: number
  p1_open: number
  p2_open: number
  p3_open: number
  /** Scoring versions the day's numbers were computed with. */
  risk_version?: number
  priority_version?: number
  /** Scoring changes that took effect at this point. */
  scoring_changes?: ScoringChangeMarker[]
  /**
   * The first day counted with today's rule after days counted with an older
   * one: a step here comes from the counting, not from the findings.
   */
  open_rule_changed?: boolean
  /** The work of the day, informational left out; null when it was not kept. */
  findings_open_work?: number | null
  /** True when the split was counted later from the findings' history. */
  recounted?: boolean
  recounted_on?: string
}

/**
 * The open findings, counted one way everywhere: the work, the informational
 * findings beside it, and what is held or not seen lately.
 */
export interface OpenFigures {
  work: number
  informational: number
  held: number
  not_seen_lately: number
  out_of_scope: number
  overdue: number
  informational_overdue: number
  rule: number
  counted_this_way_since?: string
  /** What the total was before informational findings were counted apart. */
  before?: { total: number }
}

/** Dates of the points where a scoring change of the given kind took effect. */
export function scoringChangeDates(
  points: RiskTrendPoint[],
  kind: ScoringChangeMarker['kind']
): string[] {
  return points.filter((p) => p.scoring_changes?.some((c) => c.kind === kind)).map((p) => p.date)
}

export interface ExecTopRisk {
  title: string
  severity: string
  priority_class: string
  asset_name: string
  epss_score?: number
  is_in_kev: boolean
  // Optional deep-link targets. `finding_id` is being added by a sibling API PR;
  // treat both as OPTIONAL so the UI links only when present and still ships
  // safely against an API that hasn't deployed them yet.
  finding_id?: string
  asset_id?: string
}

export interface ExecutiveSummary {
  /** Null when no asset was scanned yet. */
  risk_score_current: number | null
  /** Null when there is no earlier score to compare with. */
  risk_score_change: number | null
  p0_open: number
  p0_resolved_period: number
  p1_open: number
  p1_resolved_period?: number
  /** Live open P2 and P3 (with p0_open and p1_open: the current distribution). */
  p2_open?: number
  p3_open?: number
  /**
   * True when the figures are counted over the viewer's data scope. The stored
   * trend history is organization-wide, so a scoped viewer has no trend.
   */
  scoped?: boolean
  /** Open within SLA: null when no open finding has an SLA (not measured, never 100). */
  sla_compliance_pct: number | null
  sla_breached: number
  /** Time to fix critical findings in the period: null when none was fixed. */
  mttr_critical_hours: number | null
  mttr_critical_median_hours?: number | null
  mttr_critical_p90_hours?: number | null
  mttr_critical_sample?: number
  mttr_high_hours?: number | null
  mttr_high_median_hours?: number | null
  mttr_high_p90_hours?: number | null
  mttr_high_sample?: number
  crown_jewels_at_risk: number
  /** Assets marked as crown jewels. 0 makes "at risk" not measured, never an all-clear. */
  crown_jewels_designated?: number
  findings_total: number
  /**
   * Open findings now minus open findings when the period began, the same
   * figure as the dashboard's net change. Null when it cannot be told.
   */
  open_change?: number | null
  /** Set when the period began before reopened and held findings were recorded: complete from then on. */
  open_change_known_since?: string
  findings_resolved_period: number
  /** The open findings block; older API builds omit it. */
  open?: OpenFigures
  /** Findings whose severity was lowered to informational in the period. */
  lowered_to_informational?: number
  /** The unclassified and P3 part of the work. */
  p3_work?: number
  new_work?: number
  resolved_work?: number
  // Program Health reads these; older API builds may omit them, so keep optional
  // and let the consuming card fall back to "not yet measured" / 0.
  findings_new_period?: number
  regression_count?: number
  /** Null when no finding was fixed yet. */
  regression_rate_pct?: number | null
  /** Open findings on out-of-scope assets: in no other figure of the summary. */
  out_of_scope_open?: number
  out_of_scope_critical?: number
  top_risks: ExecTopRisk[]
}

export interface MttrAnalytics {
  by_severity: Record<string, number>
  by_priority_class: Record<PriorityClass, number>
  /** Null (with the median and p90) when nothing was remediated in the period. */
  overall_hours: number | null
  overall_median_hours?: number | null
  overall_p90_hours?: number | null
  sample_size?: number
}

/** A share or a median is null when there is nothing to measure it on. */
export interface DataQualityScorecard {
  asset_ownership_pct: number | null
  finding_evidence_pct: number | null
  median_last_seen_days: number | null
  deduplication_rate: number | null
  total_assets: number
  total_findings: number
  // Freshness signals (CTEM Discovery data-quality). `median_last_seen_age_hours`
  // is how current the whole inventory is (median observation age, all assets);
  // `stale_asset_pct` is the share not re-observed in 30 days — a coverage-decay
  // signal. Optional so the page degrades to "not measured" against an API build
  // that predates them (both are returned by current api).
  median_last_seen_age_hours?: number | null
  stale_asset_pct?: number | null
}

export interface ThreatIntelStats {
  epss: {
    critical_risk_count: number
    [k: string]: number
  }
  kev: {
    total_entries: number
    /** The tenant's open findings in the KEV catalog (older API builds omit it). */
    tenant_open_count?: number
    /** Of the tenant's open KEV findings: KEV due date passed. */
    past_due_count: number
    /** Of the tenant's open KEV findings: known ransomware use (older API builds omit it). */
    tenant_ransomware_open_count?: number
    /** Of the tenant's open KEV findings: CVE added to KEV in the last 30 days. */
    tenant_new_kev_matches_30d?: number
    /** Catalog figure (the same for every organization): KEV entries with known ransomware use. */
    ransomware_related_count: number
    /** Catalog figure: KEV entries added in the last 30 days. */
    recently_added_last_30_days: number
  }
}

export interface ExposureChainHop {
  asset_id?: string
  name?: string
  asset_type?: string
  exposure?: string
}

export interface ExposureChain {
  entry_point_name: string
  target_name: string
  hops: ExposureChainHop[]
  kev_count: number
  score: number
  is_crown_jewel: boolean
  target_criticality?: string
}

export interface ExposureChainsResponse {
  summary?: Record<string, number>
  chains: ExposureChain[]
}

export interface AttackPathsResponse {
  summary: {
    reachable_assets: number
    critical_reachable: number
    crown_jewels_at_risk: number
  }
}

export interface ScanCoverage {
  coverage_percent: number
  /** Assets a scan could cover; 0 means coverage is not measurable. */
  total_scannable?: number
  never_scanned: number
  critical_uncovered: number
}

export interface ValidationCoverage {
  overall_pct: number
  validated: number
  total: number
  // Confirm-or-downgrade outcome metric (RFC-011.2 Phase 2a). `downgraded` is the
  // count of validated findings a re-check downgraded (proved non-exploitable);
  // `downgrade_validated` is that metric's own denominator (distinct findings
  // with any validation evidence); `downgrade_pct` = downgraded ÷ that. Optional
  // so the UI degrades to "not measured" against an API build that predates 2a.
  downgraded?: number
  downgrade_validated?: number
  downgrade_pct?: number
}

export interface CtemMaturityBreakdown {
  score: number
  cycles_analyzed: number
  ctem_stage_coverage?: { covered_count: number }
}

export interface CtemMaturityTrend {
  cycles_analyzed: number
  maturity: CtemMaturityBreakdown
}

// ============================================
// CONFIG
// ============================================

const config: SWRConfiguration = {
  revalidateOnFocus: false,
  dedupingInterval: 30_000,
  // These are read-only overview panels — a failed fetch should render an empty
  // state, never retry-storm or toast.
  shouldRetryOnError: false,
}

/**
 * The SWR key: the URL, once tenant and permission are ready. Keyed by the URL
 * alone so every page reading an endpoint shares one cached answer; a tenant
 * switch drops every cached answer (tenant-provider), so this cannot leak
 * across tenants.
 */
function useKey(url: string | null, tenantId: string | null): string | null {
  const { can } = usePermissions()
  const ready = !!tenantId && !!url && can(Permission.DashboardRead)
  return ready ? url : null
}

// ============================================
// HOOKS
// ============================================

/** The MTTR window every dashboard surface uses. */
export const MTTR_WINDOW_DAYS = 90

export function useRiskTrend(tenantId: string | null, days = 90) {
  return useSWR<RiskTrendPoint[]>(
    useKey(`/api/v1/dashboard/risk-trend?days=${days}`, tenantId),
    (url: string) => get<RiskTrendPoint[]>(url),
    config
  )
}

/**
 * CTEM program metrics — MTTD for new internet-facing assets, MTTR for
 * validated exposures, owner acceptance rate. Shape is generated from the API
 * spec; a null field means "not measurable" and must render as "—".
 */
export type ProgramMetrics = ApiResponse<'/dashboard/program-metrics', 'get'>

export function useProgramMetrics(tenantId: string | null, days = 90) {
  return useSWR<ProgramMetrics>(
    useKey(`/api/v1/dashboard/program-metrics?days=${days}`, tenantId),
    (url: string) => get<ProgramMetrics>(url),
    config
  )
}

/**
 * Executive summary over the trailing `days` window (the API default when
 * omitted), so a page's period selector reaches every figure it shows.
 */
export function useExecutiveSummary(tenantId: string | null, days?: number) {
  return useSWR<ExecutiveSummary>(
    useKey(`/api/v1/dashboard/executive-summary${days ? `?days=${days}` : ''}`, tenantId),
    (url: string) => get<ExecutiveSummary>(url),
    config
  )
}

/** The open findings block of the executive summary, on its own. */
export interface OpenSummary {
  open?: OpenFigures
  /** Nothing is open and nothing was fixed lately: not measured, not 0. */
  never_found?: boolean
}

/**
 * For a page that shows nothing else of the summary: the server counts only the
 * block, the same way, and keeps the answer for a minute per organization and
 * reader's scope.
 */
export function useOpenSummary(tenantId: string | null) {
  return useSWR<OpenSummary>(
    useKey('/api/v1/dashboard/executive-summary?only=open', tenantId),
    (url: string) => get<OpenSummary>(url),
    config
  )
}

/**
 * Time to remediate over the trailing window. Every surface showing MTTR reads
 * this one hook with the same window, so they show the same figure.
 */
export function useMttrAnalytics(tenantId: string | null, days = MTTR_WINDOW_DAYS) {
  return useSWR<MttrAnalytics>(
    useKey(`/api/v1/dashboard/mttr-analytics?days=${days}`, tenantId),
    (url: string) => get<MttrAnalytics>(url),
    config
  )
}

/** Data-quality scorecard (RFC-005 Gap 5) — owner coverage lives here. */
export interface ProcessMetrics {
  approval_avg_hours: number | null
  approval_count: number
  stale_assets: number
  stale_assets_pct: number | null
  findings_without_owner: number
  avg_time_to_assign_hours: number | null
}

export function useProcessMetrics(tenantId: string | null, days = MTTR_WINDOW_DAYS) {
  return useSWR<ProcessMetrics>(
    useKey(`/api/v1/dashboard/process-metrics?days=${days}`, tenantId),
    (url: string) => get<ProcessMetrics>(url),
    config
  )
}

export function useDataQuality(tenantId: string | null) {
  return useSWR<DataQualityScorecard>(
    useKey('/api/v1/dashboard/data-quality', tenantId),
    (url: string) => get<DataQualityScorecard>(url),
    config
  )
}

// Threat intel figures belong to the Threat Intel module: with it off they
// are not asked for (the API would answer MODULE_NOT_ENABLED).
export function useThreatIntelStats(tenantId: string | null) {
  const on = useModuleEnabled('threat_intel')
  return useSWR<ThreatIntelStats>(
    useKey('/api/v1/threat-intel/stats', on ? tenantId : null),
    (url: string) => get<ThreatIntelStats>(url),
    config
  )
}

// Exposure chains and attack paths are attack-surface data: with the module
// off, or without attack_surface:paths:read, they are not asked for (the API
// would answer MODULE_NOT_ENABLED or 403).
export function useExposureChains(tenantId: string | null) {
  const { can } = usePermissions()
  const on = useModuleEnabled('attack_surface') && can(Permission.AttackPathsRead)
  return useSWR<ExposureChainsResponse>(
    useKey('/api/v1/attack-surface/exposure-chains', on ? tenantId : null),
    (url: string) => get<ExposureChainsResponse>(url),
    config
  )
}

export function useAttackPaths(tenantId: string | null) {
  const { can } = usePermissions()
  const on = useModuleEnabled('attack_surface') && can(Permission.AttackPathsRead)
  return useSWR<AttackPathsResponse>(
    useKey('/api/v1/attack-surface/attack-paths', on ? tenantId : null),
    (url: string) => get<AttackPathsResponse>(url),
    config
  )
}

export function useScanCoverage(tenantId: string | null) {
  return useSWR<ScanCoverage>(
    useKey('/api/v1/scans/coverage', tenantId),
    (url: string) => get<ScanCoverage>(url),
    config
  )
}

export function useValidationCoverage(tenantId: string | null) {
  return useSWR<ValidationCoverage>(
    useKey('/api/v1/validation/coverage', tenantId),
    (url: string) => get<ValidationCoverage>(url),
    config
  )
}

/**
 * CTEM maturity trend — MODULE-GATED behind `ctem_cycles`. Pass `enabled=false`
 * (from `useModuleEnabled('ctem_cycles')`) to skip the fetch entirely so a
 * disabled tenant never hits the 403.
 */
export function useCtemMaturityTrend(tenantId: string | null, enabled: boolean) {
  return useSWR<CtemMaturityTrend>(
    useKey(enabled ? '/api/v1/ctem-cycles/metrics/trend' : null, tenantId),
    (url: string) => get<CtemMaturityTrend>(url),
    config
  )
}
