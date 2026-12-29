/**
 * What stands behind a risk score of 0. The score alone cannot tell "a scan
 * found nothing" from "nobody looked", so every place that shows a score says
 * which one it is (docs/architecture/asset-last-scan.md).
 */
export type RiskScan =
  /** A scan reached the asset; `at` is the last one. */
  | { kind: 'scanned'; at: string }
  /** A scan reached every asset of the group or unit. */
  | { kind: 'allScanned' }
  /** No scan reached it yet. */
  | { kind: 'never' }
  /** `count` of the group's assets were never scanned. */
  | { kind: 'partly'; count: number }
  /** There are open findings: the score is below 1, not "none". */
  | { kind: 'open' }
  /** The scans of the group's assets are still being read. */
  | { kind: 'pending' }
  /** The open findings are not counted, so a score of 0 says nothing yet. */
  | { kind: 'uncounted' }
  /** The answer is not known here: claim nothing. */
  | { kind: 'unknown' }
  /** The score comes from the reported components themselves, not a scan. */
  | { kind: 'reported' }

/** The scan state of one asset, from the API's `last_scan` and its open findings. */
export function assetRiskScan(a: {
  lastScan?: { at?: string | null } | null
  findingCount?: number
}): RiskScan {
  if ((a.findingCount ?? 0) > 0) return { kind: 'open' }
  if (!a.lastScan) return { kind: 'unknown' }
  return a.lastScan.at ? { kind: 'scanned', at: a.lastScan.at } : { kind: 'never' }
}

/** The scan state of a group or a business unit, from its counts. */
export function groupRiskScan(g: {
  neverScanned?: number
  neverScannedPending?: boolean
  assetCount: number
  /** Null: not counted. */
  findingCount?: number | null
}): RiskScan {
  if (g.findingCount === null) return { kind: 'uncounted' }
  if ((g.findingCount ?? 0) > 0) return { kind: 'open' }
  if (g.neverScanned === undefined) return { kind: g.neverScannedPending ? 'pending' : 'unknown' }
  if (g.neverScanned === 0) return { kind: 'allScanned' }
  return g.neverScanned >= g.assetCount
    ? { kind: 'never' }
    : { kind: 'partly', count: g.neverScanned }
}
