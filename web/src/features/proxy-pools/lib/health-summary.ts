import type { ProxyEndpoint, ProxyPool } from '../types'

/** How many proxies are in each health state. Disabled proxies count only as disabled. */
export interface HealthSummary {
  total: number
  healthy: number
  probation: number
  quarantined: number
  disabled: number
}

const EMPTY: HealthSummary = { total: 0, healthy: 0, probation: 0, quarantined: 0, disabled: 0 }

/** The health counts of a list of proxies (one pool's endpoints). */
export function summarizeEndpoints(endpoints: Pick<ProxyEndpoint, 'enabled' | 'health'>[]) {
  const out = { ...EMPTY }
  for (const e of endpoints) {
    out.total++
    if (!e.enabled) out.disabled++
    else if (e.health.state === 'healthy') out.healthy++
    else if (e.health.state === 'probation') out.probation++
    else out.quarantined++
  }
  return out
}

/**
 * The health counts across the pools that can carry traffic: enabled pools
 * only, since a disabled pool's proxies carry no scan.
 */
export function summarizePools(pools: Pick<ProxyPool, 'enabled' | 'endpoints'>[]) {
  return pools
    .filter((p) => p.enabled)
    .map((p) => summarizeEndpoints(p.endpoints))
    .reduce(
      (a, b) => ({
        total: a.total + b.total,
        healthy: a.healthy + b.healthy,
        probation: a.probation + b.probation,
        quarantined: a.quarantined + b.quarantined,
        disabled: a.disabled + b.disabled,
      }),
      { ...EMPTY }
    )
}

/** The health states a strip tile can filter the pool cards by. */
export type HealthFilter = 'healthy' | 'probation' | 'quarantined'

/**
 * Whether a pool has at least one proxy in `state`. Only an enabled pool
 * carries traffic, so a disabled pool (or a disabled proxy) never matches,
 * the same rule the strip's counts follow.
 */
export function poolHasHealth(pool: Pick<ProxyPool, 'enabled' | 'endpoints'>, state: HealthFilter) {
  if (!pool.enabled) return false
  return pool.endpoints.some((e) => e.enabled && e.health.state === state)
}

/**
 * What the per-proxy health alone hides about a pool's reliability: the
 * health averages connections, so a pool can read "healthy" while jobs lose
 * hosts or its only proxy keeps being quarantined.
 */
export interface ReliabilityNotes {
  /** Jobs in the recent window that lost hosts to proxy faults (0: none or unknown). */
  faultedJobs: number
  /** Jobs that ended in the recent window. */
  totalJobs: number
  /** The recent window in hours. */
  windowHours: number
  /** Enabled proxies, not quarantined now, that were quarantined in the window. */
  recentlyQuarantined: number
  /** The pool carries traffic through one enabled proxy only: no failover. */
  singleProxy: boolean
}

/** The default window when the API did not say (hours). */
const DEFAULT_WINDOW_HOURS = 24

/** The reliability notes of an enabled pool; null when there is nothing to say. */
export function reliabilityNotes(
  pool: Pick<ProxyPool, 'enabled' | 'endpoints' | 'recent_jobs'>,
  now: number
): ReliabilityNotes | null {
  if (!pool.enabled) return null
  const enabled = pool.endpoints.filter((e) => e.enabled)
  const windowHours = pool.recent_jobs?.window_hours || DEFAULT_WINDOW_HOURS
  const since = now - windowHours * 3_600_000
  const recentlyQuarantined = enabled.filter((e) => {
    if (e.health.state === 'quarantined' || !e.health.last_quarantined_at) return false
    const at = Date.parse(e.health.last_quarantined_at)
    return Number.isFinite(at) && at >= since
  }).length
  const notes: ReliabilityNotes = {
    faultedJobs: pool.recent_jobs?.faulted ?? 0,
    totalJobs: pool.recent_jobs?.total ?? 0,
    windowHours,
    recentlyQuarantined,
    singleProxy: enabled.length === 1,
  }
  if (notes.faultedJobs === 0 && notes.recentlyQuarantined === 0 && !notes.singleProxy) return null
  return notes
}
