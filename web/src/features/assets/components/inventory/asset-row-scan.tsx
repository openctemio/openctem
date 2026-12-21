'use client'

/**
 * The Scan item of an asset's action menu, for the table row and the phone
 * card. It shows only for a viewer holding scans:write and scans:execute on a
 * type scans can reach (the registry's scannable_by); the server checks both
 * and the asset's scope again.
 *
 *  - domain, subdomain, IP address: "Scan now" opens the shared scan dialog
 *    with that one asset, when the scan gate (the asset page's own answer,
 *    GET /assets/{id}/attribution) lets scans reach it. The answer is
 *    requested only once that row's menu has been opened, never for the list.
 *  - other network types: "Scan…" opens the New scan form with the asset
 *    filled in; the form runs its own scope checks.
 *  - repository and types with no network address: a dimmed item with the
 *    reason (a repository is scanned through an asset group).
 */

import { useState, type ReactNode } from 'react'
import { Boxes, Play } from 'lucide-react'
import type { ActionMenuEntry } from '@/components/ui/action-menu'
import { useTranslation } from '@/context/i18n-provider'
import { isScannableAssetType, useAssetTypeRegistry } from '@/features/asset-types'
import { LazyScanAssetsDialog } from '@/features/scans/components/lazy-dialogs'
import { newScanHref } from '@/lib/context-link'
import { Permission, usePermissions } from '@/lib/permissions'
import { useAssetAttribution } from '../../hooks/use-asset-attribution'
import { excludedFromScans, scanStanding } from '../../lib/attribution'
import { scopeRefusalMessage } from '@/features/scope/lib/scope-codes'
import { scanReachFor } from '../../lib/scan-reach'
import type { Asset } from '../../types/asset.types'
import { assetScanGates } from '../asset-scanning-section'

export interface AssetRowScan {
  /** The menu items to add (none when the viewer may not scan this type). */
  entries: ActionMenuEntry[]
  /** The dialog "Scan now" opens. */
  dialog: ReactNode
  /** Tell the hook the menu was opened: only then is the scan gate asked. */
  onMenuOpenChange: (open: boolean) => void
}

export function useAssetRowScan(asset: Asset): AssetRowScan {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const { registry } = useAssetTypeRegistry()
  const [opened, setOpened] = useState(false)
  const [scanOpen, setScanOpen] = useState(false)

  const allowed = can(Permission.ScansWrite) && can(Permission.ScansExecute)
  const scannable = isScannableAssetType(registry, asset.type, asset.subType) === true
  const reach = scanReachFor(asset.type)
  const show = allowed && scannable
  const quick = show && reach === 'quick'
  // One request, for this row, after its menu was opened.
  const { attribution, error } = useAssetAttribution(quick && opened ? asset.id : null)

  const none = { entries: [], dialog: null, onMenuOpenChange: setOpened }
  if (!show) return none

  const label = t('assets.inv.scanNow', 'Scan now')
  if (reach === 'quick') {
    const gates = assetScanGates(asset, attribution, can)
    // A scope exclusion is known from the row's own triage before the scan
    // gate answers, and it vetoes that answer (excludedFromScans).
    const reason = excludedFromScans(asset, attribution)
      ? scopeRefusalMessage(t, 'excluded')
      : !attribution
        ? error
          ? t('assets.inv.scanCheckFailed', 'Could not check whether scans can reach this asset')
          : t('assets.inv.scanChecking', 'Checking whether scans can reach this asset')
        : gates.canScan
          ? undefined
          : scanStanding(t, attribution)
    return {
      entries: [
        {
          id: 'scan',
          label,
          icon: Play,
          onSelect: () => setScanOpen(true),
          disabledReason: reason,
        },
      ],
      dialog: scanOpen ? (
        <LazyScanAssetsDialog
          open={scanOpen}
          onOpenChange={setScanOpen}
          candidates={[{ id: asset.id, label: asset.name, target: asset.name.trim() }]}
        />
      ) : null,
      onMenuOpenChange: setOpened,
    }
  }
  if (reach === 'form') {
    return {
      entries: [
        {
          id: 'scan',
          label: t('assets.inv.scanForm', 'Scan…'),
          icon: Play,
          href: newScanHref({ assetIds: [asset.id], from: { kind: 'asset', id: asset.id } }),
        },
      ],
      dialog: null,
      onMenuOpenChange: setOpened,
    }
  }
  const entries: ActionMenuEntry[] = [
    {
      id: 'scan',
      label: t('assets.actions.scan', 'Scan'),
      icon: Play,
      disabledReason:
        reach === 'repository'
          ? t(
              'assets.inv.scanRepository',
              'A repository is scanned through an asset group. Scan the group it is in, or add it to one first.'
            )
          : t(
              'assets.inv.scanNoAddress',
              'Scans from here reach network addresses. This type of asset has no address to scan.'
            ),
    },
  ]
  if (reach === 'repository' && can(Permission.AssetGroupsRead)) {
    entries.push({
      id: 'scan-groups',
      label: t('assets.inv.openGroups', 'Open asset groups'),
      icon: Boxes,
      href: '/assets/groups',
    })
  }
  return { entries, dialog: null, onMenuOpenChange: setOpened }
}
