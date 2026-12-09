'use client'

/**
 * The asset header's scan-scope chip (research 129 §3.1): may scans reach
 * this asset now. It shows the same gate answer as the inventory's scope
 * badge: from the list row's triage when the list asked for it, else from
 * the asset's attribution (`GET /assets/{id}/attribution`, cached and shared
 * with the Details tab). The API is the authority; this only reads it.
 */

import type { Asset, AssetTriage } from '../types/asset.types'
import type { AssetAttribution } from '../lib/attribution'
import { isScannableAssetType, useAssetTypeRegistry } from '@/features/asset-types'
import { useAssetAttribution } from '../hooks/use-asset-attribution'
import { ScopeTriageBadge } from './inventory/scope-triage-badge'

/** The triage shape the scope badge reads, from an attribution answer. */
export function triageFromAttribution(a: AssetAttribution): AssetTriage {
  return {
    attributionState: a.state,
    confidence: a.confidence,
    humanDecided: a.human_decided,
    scanAllowed: a.active_checks_allowed,
    scanBlockedBy: a.active_checks_blocked_by,
    scanRefusalCode: a.blocked_code || (a.active_checks_allowed ? undefined : 'no_entry'),
    scopeStatus: scopeStatusFromAttribution(a),
  }
}

/** The attribution's scope answer in the list's scope_status words. */
function scopeStatusFromAttribution(a: AssetAttribution): AssetTriage['scopeStatus'] {
  if (a.blocked_code === 'excluded') return 'excluded'
  switch (a.scope_status) {
    case 'in_scope':
      return 'in_scope'
    case 'out_of_scope':
      return 'not_covered'
    case 'internal':
    case 'not_applicable':
      return 'internal'
  }
  return undefined
}

export function AssetScopeChip({
  asset,
}: {
  asset: Pick<Asset, 'id' | 'triage'> & Partial<Pick<Asset, 'type' | 'subType'>>
}) {
  // Fetch only when the row did not bring its triage, and only for a type
  // scans can reach (the registry's scannable_by).
  const { registry } = useAssetTypeRegistry()
  const applies = !asset.type || isScannableAssetType(registry, asset.type, asset.subType) !== false
  const { attribution } = useAssetAttribution(asset.triage || !applies ? null : asset.id)
  const triage = asset.triage ?? (attribution ? triageFromAttribution(attribution) : undefined)
  if (!triage) return null
  return <ScopeTriageBadge triage={triage} />
}
