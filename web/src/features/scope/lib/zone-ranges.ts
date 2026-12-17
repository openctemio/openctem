/**
 * The addresses and ranges a scan zone should start with, from targets
 * refused for want of one (`zone_none`): the target itself when it is an
 * address or CIDR range, else the address it resolved to. Distinct, in the
 * given order. Shared by the New scan refusal groups and the refusal panel,
 * so "Create a zone for these ranges" proposes the same ranges everywhere.
 */

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/
const RANGE = /^(\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?|[0-9a-f]*:[0-9a-f:]+(\/\d{1,3})?)$/i

/** A refused target as the scope gate reports it. */
export interface ZoneRangeSource {
  target?: string
  resolved?: string[]
}

/** The internal address of a refused target: what it resolved to, or itself. */
export function internalAddressOf(r: ZoneRangeSource): string | undefined {
  if (r.resolved && r.resolved.length > 0) return r.resolved[0]
  const t = (r.target ?? '').trim()
  if (IPV4.test(t) || (t.includes(':') && /^[0-9a-f:]+$/i.test(t))) return t
  return undefined
}

/** The ranges to start a scan zone with for these refused targets. */
export function zoneRangesOfTargets(results: ZoneRangeSource[]): string[] {
  const out: string[] = []
  for (const r of results) {
    const t = (r.target ?? '').trim()
    const v = RANGE.test(t) ? t : internalAddressOf(r)
    if (v && !out.includes(v)) out.push(v)
  }
  return out
}
