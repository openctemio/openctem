/**
 * Scope entries (RFC-054 §4.1, §6.1): what an entry covers, its state and its
 * expiry, in words. Pure helpers shared by the Scope page, the entry dialog
 * and the scan dialog.
 */

import { Clock } from 'lucide-react'
import {
  CheckCircleGlyph,
  SlashedCircleGlyph,
  type StatusGlyph,
} from '@/components/ui/status-glyphs'
import type { StatusTone } from '@/lib/status-colors'
import type { ApiScopeTarget } from '../api/scope-api.types'

export type ScopeEntryStatus =
  'active' | 'pending' | 'inactive' | 'rejected' | 'expired' | 'superseded'

export const SCOPE_ENTRY_STATUSES: ScopeEntryStatus[] = [
  'active',
  'pending',
  'expired',
  'inactive',
  'rejected',
  'superseded',
]

export const SCOPE_ENTRY_STATUS_LABEL: Record<ScopeEntryStatus, string> = {
  active: 'Active',
  pending: 'Pending approval',
  inactive: 'Inactive',
  rejected: 'Rejected',
  expired: 'Expired',
  superseded: 'Replaced',
}

/**
 * An entry's state on the shared workflow tones (research/247 section 4):
 * pending waits for approvals, active is done, and an inactive, rejected or
 * expired entry ended without authorizing anything.
 */
export const SCOPE_ENTRY_STATUS_TONE: Record<
  ScopeEntryStatus,
  { tone: StatusTone; icon: StatusGlyph }
> = {
  active: { tone: 'resolved', icon: CheckCircleGlyph },
  pending: { tone: 'waiting', icon: Clock },
  inactive: { tone: 'closed', icon: SlashedCircleGlyph },
  rejected: { tone: 'closed', icon: SlashedCircleGlyph },
  expired: { tone: 'closed', icon: SlashedCircleGlyph },
  superseded: { tone: 'closed', icon: SlashedCircleGlyph },
}

export const SCOPE_ENTRY_STATUS_HINT: Record<ScopeEntryStatus, string> = {
  active: 'Authorizes probes now.',
  pending: 'Authorizes nothing until it has its approvals.',
  inactive: 'Deactivated: authorizes nothing.',
  rejected: 'Declined: never took effect.',
  expired: 'Its time ran out: authorizes nothing.',
  superseded: 'Its pattern was replaced by a new entry: authorizes nothing, kept for its history.',
}

export function entryStatus(e: Pick<ApiScopeTarget, 'status'>): ScopeEntryStatus {
  const s = e.status ?? ''
  return (SCOPE_ENTRY_STATUSES as string[]).includes(s) ? (s as ScopeEntryStatus) : 'inactive'
}

/** The apex of a wildcard pattern: "*.x" and "**.x" -> "x"; anything else "". */
export function wildcardApex(pattern: string): string {
  const p = pattern.trim()
  if (p.startsWith('**.')) return p.slice(3)
  if (p.startsWith('*.')) return p.slice(2)
  return ''
}

/**
 * What an entry covers, in words (§4.1). `covers` is the server's own
 * reading (name, domain_and_subdomains, addresses, pattern); the pattern is
 * used when the server sent none.
 */
export function coversText(
  e: { pattern?: string; covers?: string; target_type?: string },
  t?: CoversT
): string {
  // Through the catalog when the caller passes t (a vi page read
  // "Covers every address in ..." in English); English otherwise.
  const tr: CoversT = t ?? ((_k, fallback, v) => fill(fallback, v))
  const pattern = (e.pattern ?? '').trim()
  const apex = wildcardApex(pattern)
  const kind = e.target_type ?? ''
  if (kind === 'repository') {
    // One repository needs no second line: its path is the row's title.
    if (!pattern.includes('*')) return ''
    if (pattern.endsWith('/*') && !pattern.slice(0, -2).includes('*'))
      return tr('scope.coversText.repositories', 'every repository under {path}', {
        path: pattern.slice(0, -2),
      })
  }
  const covers =
    e.covers ||
    (apex
      ? 'domain_and_subdomains'
      : kind === 'domain' || kind === 'subdomain'
        ? 'name'
        : kind === 'ip_address' || kind === 'ip_range' || kind === 'cidr'
          ? 'addresses'
          : '')
  switch (covers) {
    case 'domain_and_subdomains':
      return apex
        ? tr('scope.coversText.subtree', '{apex} and every name below it', { apex })
        : tr('scope.coversText.domainSubtree', 'The domain and every name below it')
    case 'name':
      return tr('scope.coversText.only', '{pattern} only', { pattern })
    case 'addresses':
      return pattern.includes('/') || pattern.includes('-')
        ? tr('scope.coversText.range', 'every address in {pattern}', { pattern })
        : tr('scope.coversText.only', '{pattern} only', { pattern })
    default:
      return pattern ? tr('scope.coversText.matching', 'names matching {pattern}', { pattern }) : ''
  }
}

type CoversT = (key: string, fallback: string, vars?: Record<string, string>) => string

function fill(s: string, v?: Record<string, string>): string {
  return v ? s.replace(/\{(\w+)\}/g, (m, k: string) => v[k] ?? m) : s
}

/** Whole days until `iso` from `now` (ceil; negative once past). */
export function daysUntil(iso: string, now: number = Date.now()): number {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return 0
  return Math.ceil((t - now) / 86_400_000)
}

/**
 * "Expires in 3 days", "Expires today", "Expired 2 days ago", "Permanent".
 * `verb: 'blocked'` words a path exclusion's testing window ("Blocked again in 3 days").
 * Through the catalog when the caller passes t (a vi page read "Expires in 7 days"); English otherwise.
 */
export function expiryText(
  expiresAt: string | undefined | null,
  now: number = Date.now(),
  t?: CoversT,
  verb: 'expires' | 'blocked' = 'expires'
): string {
  const tr: CoversT = t ?? ((_k, fallback, v) => fill(fallback, v))
  const permanent = () => tr('scope.expiry.permanent', 'Permanent')
  if (!expiresAt) return permanent()
  const t0 = Date.parse(expiresAt)
  if (Number.isNaN(t0)) return permanent()
  const ms = t0 - now
  if (ms <= 0) {
    const ago = Math.floor(-ms / 86_400_000)
    if (ago === 0) return tr('scope.expiry.expiredToday', 'Expired today')
    return ago === 1
      ? tr('scope.expiry.expiredDay', 'Expired 1 day ago')
      : tr('scope.expiry.expiredDays', 'Expired {n} days ago', { n: String(ago) })
  }
  const lead = verb === 'blocked' ? 'Blocked again in' : 'Expires in'
  const k = verb === 'blocked' ? 'scope.expiry.blockedIn' : 'scope.expiry.in'
  const hours = Math.ceil(ms / 3_600_000)
  if (hours < 24) {
    return hours === 1
      ? tr(`${k}Hour`, `${lead} 1 hour`)
      : tr(`${k}Hours`, `${lead} {n} hours`, { n: String(hours) })
  }
  const days = Math.ceil(ms / 86_400_000)
  return days === 1
    ? tr(`${k}Day`, `${lead} 1 day`)
    : tr(`${k}Days`, `${lead} {n} days`, { n: String(days) })
}

export const TIER_LABEL: Record<string, string> = {
  t0: 'Passive',
  t1: 'Safe active',
  t2: 'Intrusive',
}

export const TIER_HINT: Record<string, string> = {
  t0: 'Passive only: DNS, certificates, public sources. Nothing is sent to the target.',
  t1: 'Safe active checks: port scans, HTTP probes, non-intrusive templates.',
  t2: 'Intrusive tests that may change state. Needs an expiry, an approval and a verified domain.',
}

/** The tools each tier lets run (the stage catalog's default tools). */
export const TIER_TOOLS: Record<string, string> = {
  t0: 'subfinder, dnsx',
  t1: 'naabu, httpx, katana, nuclei (safe templates)',
  t2: 'ZAP web application scans that send attack payloads',
}

/** Approvals still needed, never below 0. */
export function approvalsMissing(e: Pick<ApiScopeTarget, 'approvals' | 'approvals_required'>) {
  return Math.max(0, (e.approvals_required ?? 0) - (e.approvals?.length ?? 0))
}

/**
 * Whether `userId` may approve `e`: it is pending, they did not create
 * (request or widen) it, and they have not approved it yet. The server
 * decides; this only hides a button that would be refused.
 */
export function canApproveEntry(
  e: Pick<ApiScopeTarget, 'status' | 'created_by' | 'approvals'>,
  userId: string | undefined
): boolean {
  if (entryStatus(e) !== 'pending' || !userId) return false
  if (e.created_by?.id === userId) return false
  return !(e.approvals ?? []).some((a) => a.user_id === userId)
}

/** The scope entry pattern a domain-coverage choice stands for. */
export function patternForCoverage(name: string, coverage: 'name' | 'subdomains'): string {
  const host = wildcardApex(name) || name.trim()
  return coverage === 'subdomains' ? `*.${host}` : host
}

/**
 * The expiry bound of an entry of `tier` (RFC-054 §12.4): intrusive (t2)
 * entries follow the owner's t2 limit, every other entry the one-off limit.
 * `permanent` says whether the entry may have no expiry at all.
 */
export function expiryBoundFor(
  tier: string,
  settings:
    { one_off_max_days?: number; t2_max_days?: number; t2_permanent_allowed?: boolean } | undefined
): { maxDays: number; permanent: boolean } {
  if (tier === 't2') {
    return {
      maxDays: Math.max(1, settings?.t2_max_days ?? 30),
      permanent: settings?.t2_permanent_allowed ?? false,
    }
  }
  return { maxDays: Math.max(1, settings?.one_off_max_days ?? 7), permanent: true }
}

/** The durations offered for an expiring entry, in days. */
export const DURATION_PRESET_DAYS = [7, 30, 90, 365] as const

/**
 * What a new or edited entry may last, for its tier and the caller:
 * - permanent: allowed, forbidden (offered disabled with the reason: an
 *   owner may allow it) or hidden (a member request always expires);
 * - expiring: whether an expiry is allowed at all;
 * - maxDays: the longest expiry, in days.
 */
export interface DurationPolicy {
  maxDays: number
  permanent: 'allowed' | 'forbidden' | 'hidden'
  expiring: boolean
}

type DurationSettings = {
  one_off_targets?: string
  one_off_max_days?: number
  t2_max_days?: number
  t2_permanent_allowed?: boolean
}

export function durationPolicy(
  tier: string,
  settings: DurationSettings | undefined,
  opts: { isRequest: boolean }
): DurationPolicy {
  const { maxDays, permanent } = expiryBoundFor(tier, settings)
  if (opts.isRequest) return { maxDays, permanent: 'hidden', expiring: true }
  if (tier === 't2') {
    return { maxDays, permanent: permanent ? 'allowed' : 'forbidden', expiring: true }
  }
  return {
    maxDays,
    permanent: 'allowed',
    expiring: (settings?.one_off_targets ?? 'admins_and_requests') !== 'disabled',
  }
}

/** How long an entry lasts: no expiry, a number of days from now, or as it is. */
export type DurationChoice =
  { kind: 'permanent' } | { kind: 'days'; days: number; custom?: boolean } | { kind: 'keep' }

/** The preset durations under the limit, and the limit itself when it is not one. */
export function presetDays(maxDays: number): number[] {
  const out: number[] = DURATION_PRESET_DAYS.filter((d) => d <= maxDays)
  if (!out.includes(maxDays)) out.push(maxDays)
  return out
}

/** The longest duration the policy allows: permanent when allowed, else its day limit. */
export function defaultDuration(p: DurationPolicy): DurationChoice {
  if (p.permanent === 'allowed' || !p.expiring) return { kind: 'permanent' }
  return { kind: 'days', days: p.maxDays }
}

/** Whether the policy allows the choice. */
export function durationAllowed(c: DurationChoice, p: DurationPolicy): boolean {
  if (c.kind === 'keep') return true
  if (c.kind === 'permanent') return p.permanent === 'allowed'
  return p.expiring && c.days >= 1 && c.days <= p.maxDays
}

/** The user's choice while the policy allows it, otherwise the default. */
export function resolveDuration(c: DurationChoice | null, p: DurationPolicy): DurationChoice {
  return c && durationAllowed(c, p) ? c : defaultDuration(p)
}

const DAY_MS = 86_400_000

function startOfDay(d: Date): Date {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate())
}

/** The day an entry expiring in `days` ends on. */
export function expiryDateFor(days: number, now: Date = new Date()): Date {
  const d = startOfDay(now)
  d.setDate(d.getDate() + days)
  return d
}

/** "YYYY-MM-DD", for a date input. */
export function isoDay(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

/** Whole days from today to the "YYYY-MM-DD" day (0 when it does not parse). */
export function daysToDay(day: string, now: Date = new Date()): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day)
  if (!m) return 0
  const target = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]))
  return Math.round((target.getTime() - startOfDay(now).getTime()) / DAY_MS)
}

/** "9 Nov 2026" in the reader's language. */
export function formatDay(d: Date, locale = 'en'): string {
  return new Intl.DateTimeFormat(locale === 'en' ? 'en-GB' : locale, {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(d)
}

/**
 * What authorizes probing the entry's targets, in words (the Scope list's
 * "Authorized by"): a CI trust that manages it, a bug-bounty program, a
 * letter of authorization, a self-attestation, or ownership (the default).
 */
export function authorizedByText(
  e: {
    authorization_source?: string
    origin?: string
    managed_by?: { trust_name?: string }[]
  },
  t?: CoversT
): string {
  const tr: CoversT = t ?? ((_k, fallback, v) => fill(fallback, v))
  const trusts =
    e.origin === 'ci_trust' ? (e.managed_by ?? []).flatMap((m) => m.trust_name || []) : []
  if (trusts.length === 1)
    return tr('scope.authorizedBy.ciTrust', 'CI/CD connection {name}', {
      name: plainName(trusts[0]),
    })
  if (trusts.length > 1)
    return tr('scope.authorizedBy.ciTrusts', 'CI/CD connections {names}', {
      names: trusts.map(plainName).join(', '),
    })
  switch (e.authorization_source) {
    case 'program':
      return tr('scope.authorizedBy.program', 'A bug bounty program')
    case 'authorization_letter':
      return tr('scope.authorizedBy.letter', 'A letter of authorization')
    case 'self_attestation':
      return tr('scope.authorizedBy.selfAttestation', 'Attested by a member')
    default:
      return tr('scope.authorizedBy.ownership', 'Our organization owns it')
  }
}

/** A CI trust still manages the entry (it changes through the trust). */
export function ciTrustManaged(e: { origin?: string; managed_by?: unknown[] }): boolean {
  return e.origin === 'ci_trust' && (e.managed_by?.length ?? 0) > 0
}

/**
 * One CI/CD connection, on the tab where a repository is blocked (a
 * connection without that tab opens its rules); the list when it is unknown.
 */
export function connectionHref(id?: string): string {
  const list = '/ci-cd?tab=connections'
  return id ? `${list}&connection=${encodeURIComponent(id)}&connection_tab=newRepos` : list
}

/**
 * A name from data shown as plain words: a " · " between its parts (as some
 * stored names carry) reads as a comma.
 */
export function plainName(name: string): string {
  return name.replace(/\s*[\u00b7\u2022]\s*/g, ', ')
}
