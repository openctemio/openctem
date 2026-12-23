/**
 * Limits (api docs/architecture/limits.md): the limit keys in display order,
 * their English names, and how a limit reads. -1 is unlimited.
 */

export const LIMIT_KEYS = [
  'seats',
  'assets',
  'sensors',
  'api_keys',
  'ci_trusts',
  'sso_connections',
  'invites_per_day',
  'open_invitations',
  'platform_scans_per_day',
  'platform_scans_concurrent',
  'findings',
  'lifecycle_sub_statuses',
  'lifecycle_schemes',
  'storage_mb',
  'orgs_per_user',
  'dashboard_refresh_floor_minutes',
  'content_sources',
  'content_storage_mb',
  'content_sync_floor_minutes',
  'content_snapshot_max_mb',
] as const
export type LimitKey = (typeof LIMIT_KEYS)[number]

/** Keys that can be set for one organization (orgs_per_user is per person). */
export const ORGANIZATION_LIMIT_KEYS: readonly LimitKey[] = LIMIT_KEYS.filter(
  (k) => k !== 'orgs_per_user'
)

/** -1: the limit does not apply. */
export const UNLIMITED = -1

/** English names; the translated ones are limits.key.<key>. */
export const LIMIT_KEY_LABEL: Record<LimitKey, string> = {
  seats: 'Seats',
  assets: 'Assets',
  sensors: 'Sensors',
  api_keys: 'API keys',
  ci_trusts: 'CI trust configurations',
  sso_connections: 'Single sign-on connections',
  invites_per_day: 'Invitations a day',
  open_invitations: 'Open invitations',
  platform_scans_per_day: 'Platform scans a day',
  platform_scans_concurrent: 'Concurrent platform scans',
  findings: 'Findings',
  lifecycle_sub_statuses: 'Finding sub-statuses',
  lifecycle_schemes: 'Finding lifecycles',
  storage_mb: 'Storage (MiB)',
  orgs_per_user: 'Organizations per person',
  dashboard_refresh_floor_minutes: 'Dashboard refresh floor (minutes)',
  content_sources: 'Rule sources',
  content_storage_mb: 'Rule snapshot storage (MiB)',
  content_sync_floor_minutes: 'Rule source sync floor (minutes)',
  content_snapshot_max_mb: 'Largest rule snapshot (MiB)',
}

export function isLimitKey(k: string | undefined): k is LimitKey {
  return !!k && (LIMIT_KEYS as readonly string[]).includes(k)
}

/**
 * Limits that apply also when none is set: the server uses this number then,
 * so such a limit is never unlimited (api tenant.MaxOpenInvitations).
 */
const DEFAULT_LIMITS: Partial<Record<LimitKey, number>> = { open_invitations: 500 }

/** The number that applies to `key` when no limit is set, if there is one. */
export function defaultLimit(key: string | undefined): number | undefined {
  return isLimitKey(key) ? DEFAULT_LIMITS[key] : undefined
}

/** How a limit reads: "20", "500 (default)" when none is set, or "Unlimited". */
export function limitText(
  key: string | undefined,
  limit: number | undefined,
  t: (key: string, fallback?: string, vars?: Record<string, string | number>) => string
): string {
  if (limit !== undefined && limit !== UNLIMITED) return String(limit)
  const standard = defaultLimit(key)
  return standard === undefined
    ? t('limits.unlimited', 'Unlimited')
    : t('limits.default', '{value} (default)', { value: standard })
}

/** Share of the limit used, 0..100; null when unlimited or the limit is 0. */
export function usagePercent(used: number, set: number | undefined, key?: string): number | null {
  const limit = set === undefined || set === UNLIMITED ? defaultLimit(key) : set
  if (limit === undefined || limit <= 0) return null
  return Math.min(100, Math.round((used / limit) * 100))
}

/** Empty = unlimited (-1); otherwise a whole number of 0 or more; null when invalid. */
export function parseLimit(v: string): number | null {
  const s = v.trim()
  if (s === '') return UNLIMITED
  if (!/^\d+$/.test(s)) return null
  const n = Number(s)
  return Number.isSafeInteger(n) ? n : null
}
