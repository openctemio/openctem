/**
 * Business units and services share the criticality scale critical, high,
 * medium, low. A lower value can lower the effective criticality of every
 * linked asset, and so the priority of its findings: the API then asks for a
 * reason (and changing criticality at all needs the priority rules
 * permission). Mirrors businessunit.CriticalityLowered on the server.
 */
const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 }

export function isCriticalityLowered(from: string | undefined, to: string | undefined): boolean {
  const t = RANK[to ?? ''] ?? 0
  return t > 0 && t < (RANK[from ?? ''] ?? 0)
}
