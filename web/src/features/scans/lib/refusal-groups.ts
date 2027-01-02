/**
 * The Review step's refused targets, grouped by what would fix them
 * (RFC-054 §6.4): one group per reason, so 281 refusals read as three or
 * four decisions with one action each instead of 281 rows. Pure: the codes,
 * rules and fixes are the server's; nothing here decides whether a target
 * may be scanned.
 */

import type { ApiScopeCheckResult, ApiScopeFix } from '@/features/scope'
import {
  internalAddressOf as sharedInternalAddressOf,
  zoneRangesOfTargets,
} from '@/features/scope/lib/zone-ranges'

/** What one group asks the user to do. */
export type RefusalGroupKind =
  | 'proof' // platform sensors (or intrusive probes) need a verified domain
  | 'platform' // only program entries cover it: platform sensors never probe it
  | 'zone' // private address outside every scan zone, or a zone without sensors
  | 'sensorPrivate' // the zone's sensor hosts do not allow internal targets
  | 'sensorNew' // the zone's sensors may not scan yet
  | 'zoneChoice' // the address is in several zones
  | 'unresolved' // a name with no DNS answer: fix DNS or scan its address
  | 'entry' // the scope entry that covers it is pending, deactivated or expired
  | 'scope' // nothing in scope covers it (or not at this tier / these ports)
  | 'ownership' // excluded, rejected, waiting for review, third party
  | 'access' // outside the caller's data scope
  | 'invalid' // not a valid target, or the platform does not allow it

const KIND_OF_CODE: Record<string, RefusalGroupKind> = {
  proof_required: 'proof',
  program_platform: 'platform',
  unresolved: 'unresolved',
  zone_none: 'zone',
  zone_no_sensor: 'zone',
  zone_sensor_mismatch: 'zone',
  zone_sensor_no_private: 'sensorPrivate',
  zone_sensor_new: 'sensorNew',
  ambiguous_zone: 'zoneChoice',
  entry_pending: 'entry',
  entry_inactive: 'entry',
  entry_expired: 'entry',
  no_entry: 'scope',
  tier_exceeds: 'scope',
  constrained: 'scope',
  guardrailed: 'scope',
  low_impact: 'scope',
  web_ports_only: 'scope',
  excluded: 'ownership',
  rejected: 'ownership',
  vantage_out_of_scope: 'ownership',
  needs_review: 'ownership',
  candidate: 'ownership',
  dependency: 'ownership',
  monitor_only: 'ownership',
  wildcard_only: 'ownership',
  provider_address: 'scope',
  out_of_data_scope: 'access',
  not_an_asset: 'access',
  invalid_target: 'invalid',
  not_one_target: 'invalid',
  deny_list: 'invalid',
}

/** Display order: what the user can fix in one click first. */
const ORDER: RefusalGroupKind[] = [
  'entry',
  'proof',
  'platform',
  'zone',
  'sensorPrivate',
  'sensorNew',
  'zoneChoice',
  'unresolved',
  'scope',
  'ownership',
  'access',
  'invalid',
]

/** A remedy action the server ranks for a refused target. */
export type RemedyAction = 'run_on_tenant_sensor' | 'verify_domain' | 'lower_intensity' | 'remove'

/**
 * One ranked remedy for a whole group: the server's remedies of its members,
 * in the server's order. verify_domain carries every distinct domain;
 * lower_intensity the lowest tier any member needs (so lowering to it fixes
 * every member that offered it).
 */
export interface GroupRemedy {
  action: RemedyAction
  domains: string[]
  tier?: number
}

export interface RefusalGroup {
  /** Stable key (kind, or kind + entry id for entry groups). */
  key: string
  kind: RefusalGroupKind
  /** The refusal code all members share (entry groups: pending/inactive/expired). */
  code: string
  results: ApiScopeCheckResult[]
  /** The covering entry (entry groups). */
  rule?: { id?: string; pattern?: string }
  /** Fixes of the group's first member that act on the whole group. */
  fixes: ApiScopeFix[]
  /** Distinct domains to verify (proof groups). */
  domains: string[]
  /** The server's ranked remedies for the group, best first, remove last. */
  remedies: GroupRemedy[]
}

const warnedCodes = new Set<string>()

/** Whether the group of this code is known (not the fallback). */
export function isKnownRefusalCode(code: string | undefined): boolean {
  return Object.hasOwn(KIND_OF_CODE, code ?? '')
}

export function refusalKind(code: string | undefined): RefusalGroupKind {
  if (isKnownRefusalCode(code)) return KIND_OF_CODE[code as string]
  // An unmapped code lands in "invalid" with the server's own reason; say so
  // in development so the missing mapping is added, not hidden.
  if (code && process.env.NODE_ENV !== 'production' && !warnedCodes.has(code)) {
    warnedCodes.add(code)
    console.warn(`refusal-groups: unknown refusal code "${code}", grouped as invalid`)
  }
  return 'invalid'
}

/** Fix actions that change one shared thing (an entry), safe to offer once. */
const ENTRY_FIXES = new Set(['approve_entry', 'activate_entry', 'renew_entry'])

/**
 * Groups the refused results. Entry refusals are grouped per covering entry
 * (one Approve or Activate for all the names it covers); the rest per kind.
 */
export function groupRefusals(results: readonly ApiScopeCheckResult[]): RefusalGroup[] {
  const groups = new Map<string, RefusalGroup>()
  for (const r of results) {
    if (r.allowed) continue
    const kind = refusalKind(r.code)
    const key = kind === 'entry' ? `entry:${r.rule?.id ?? r.rule?.pattern ?? r.code}` : kind
    let g = groups.get(key)
    if (!g) {
      g = {
        key,
        kind,
        code: r.code ?? '',
        results: [],
        rule: kind === 'entry' ? r.rule : undefined,
        fixes:
          kind === 'entry' ? (r.fixes ?? []).filter((f) => ENTRY_FIXES.has(f.action ?? '')) : [],
        domains: [],
        remedies: [],
      }
      groups.set(key, g)
    }
    g.results.push(r)
    mergeRemedies(g.remedies, r)
    if (kind === 'proof') {
      for (const f of r.fixes ?? []) {
        const d = f.action === 'verify_domain' ? (f.domain ?? f.pattern) : undefined
        if (d && !g.domains.includes(d)) g.domains.push(d)
      }
    }
  }
  return [...groups.values()].sort(
    (a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || b.results.length - a.results.length
  )
}

const REMEDY_ACTIONS = new Set<string>([
  'run_on_tenant_sensor',
  'verify_domain',
  'lower_intensity',
  'remove',
])

/** Adds one result's remedies to the group's, keeping the server's order. */
function mergeRemedies(into: GroupRemedy[], r: ApiScopeCheckResult) {
  for (const rem of r.remedies ?? []) {
    const action = rem.action ?? ''
    if (!REMEDY_ACTIONS.has(action)) continue
    let g = into.find((x) => x.action === action)
    if (!g) {
      g = { action: action as RemedyAction, domains: [] }
      // remove stays last, whatever order members arrive in.
      const removeAt = into.findIndex((x) => x.action === 'remove')
      if (action !== 'remove' && removeAt >= 0) into.splice(removeAt, 0, g)
      else into.push(g)
    }
    if (rem.domain && !g.domains.includes(rem.domain)) g.domains.push(rem.domain)
    if (typeof rem.tier === 'number')
      g.tier = g.tier === undefined ? rem.tier : Math.min(g.tier, rem.tier)
  }
}

/** The group's remedy for an action, when the server offered it. */
export function groupRemedy(g: RefusalGroup, action: RemedyAction): GroupRemedy | undefined {
  return g.remedies.find((r) => r.action === action)
}

/**
 * The internal address a zone refusal is about: what the hostname resolved
 * to, or the target itself when it is an address. Undefined otherwise.
 */
export function internalAddressOf(r: ApiScopeCheckResult): string | undefined {
  return sharedInternalAddressOf(r)
}

/**
 * The addresses and ranges to start a scan zone with for a zone group: the
 * target when it is an address or CIDR range, else the address it resolved to.
 * Distinct, in the group's order.
 */
export function zoneRangesOf(g: RefusalGroup): string[] {
  return zoneRangesOfTargets(g.results)
}
