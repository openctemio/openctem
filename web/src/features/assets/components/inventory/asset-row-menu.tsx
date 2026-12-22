'use client'

import { Crown, ExternalLink, MoreHorizontal, Pencil, ScanSearch, Trash2 } from 'lucide-react'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { assetDetailHref } from '@/features/findings/lib/asset-link'
import { scopeCheckHref } from '@/features/scope/lib/scope-check-link'
import type { TypeView } from '@/features/asset-types/lib/type-view'
import { usePermissions } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { rowActionsFor } from '../../lib/type-actions'
import type { Asset } from '../../types/asset.types'
import { useAssetRowScan } from './asset-row-scan'

interface AssetRowMenuProps {
  asset: Asset
  /** The list is one type: its own actions (a repository's Sync). */
  typeView: TypeView | null
  /** Trigger size: dense (28) in a table row, the default; `icon` on a phone card. */
  size?: 'icon-sm' | 'icon'
  /** Open the edit form; absent without assets:write. */
  onEdit?: (asset: Asset) => void
  /** Mark as crown jewel or remove from crown jewels; absent without assets:write. */
  onToggleCrownJewel?: (asset: Asset) => void
  /** Ask to delete; absent without assets:delete. */
  onDelete?: (asset: Asset) => void
  /** Offer "Is it in scope?" (a scannable type, and the caller may run the scope check). */
  canCheckScope?: boolean
}

/**
 * An asset's action menu. The table row and the phone card render this one
 * component, so the two never offer different actions: the details page, the
 * asset's own actions (its link, copy, a repository's Sync), Edit,
 * the crown-jewel toggle, then Delete. An action shows only with its permissions (the API checks
 * again); one that does not apply to this asset is dimmed with the reason.
 */
export function AssetRowMenu({
  asset,
  typeView,
  size = 'icon-sm',
  onEdit,
  onToggleCrownJewel,
  onDelete,
  canCheckScope = false,
}: AssetRowMenuProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const actions = rowActionsFor(asset, typeView, t).filter((a) =>
    a.permissions.every((p) => can(p))
  )
  const scan = useAssetRowScan(asset)
  const items: ActionMenuEntry[] = [
    {
      id: 'details',
      label: t('assets.inv.openDetails', 'Open details page'),
      icon: ExternalLink,
      href: assetDetailHref(asset.id),
    },
    ...(canCheckScope && asset.name
      ? [
          {
            id: 'scope-check',
            label: t('assets.inv.checkScope', 'Is it in scope?'),
            icon: ScanSearch,
            href: scopeCheckHref([asset.name]),
          },
        ]
      : []),
    ...actions.map((a) => ({
      id: a.id,
      label: a.label,
      icon: a.icon,
      onSelect: () => void a.run(asset),
      disabledReason: a.unavailable?.(asset),
    })),
    ...scan.entries,
    ...(onEdit
      ? [
          {
            id: 'edit',
            label: t('assets.inv.edit', 'Edit'),
            icon: Pencil,
            onSelect: () => onEdit(asset),
          },
        ]
      : []),
    ...(onToggleCrownJewel
      ? [
          {
            id: 'crown-jewel',
            label: asset.isCrownJewel
              ? t('crownJewels.unmark.action', 'Remove from crown jewels')
              : t('crownJewels.mark.action', 'Mark as crown jewel'),
            icon: Crown,
            onSelect: () => onToggleCrownJewel(asset),
          },
        ]
      : []),
    ...(onDelete
      ? [
          {
            id: 'delete',
            label: t('assets.inv.delete', 'Delete'),
            icon: Trash2,
            destructive: true,
            onSelect: () => onDelete(asset),
          },
        ]
      : []),
  ]
  const name = toDisplayText(asset.name, 80)
  const label = t('assets.inv.actionsFor', 'Actions for {name}', { name })
  return (
    <>
      <ActionMenu
        onOpenChange={scan.onMenuOpenChange}
        items={items}
        title={name}
        label={label}
        trigger={
          // Literal sizes: the icon-button guard reads them statically.
          size === 'icon' ? (
            <Button size="icon" variant="ghost" aria-label={label}>
              <MoreHorizontal className="h-4 w-4" aria-hidden />
            </Button>
          ) : (
            <Button size="icon-sm" variant="ghost" aria-label={label}>
              <MoreHorizontal className="h-4 w-4" aria-hidden />
            </Button>
          )
        }
      />
      {scan.dialog}
    </>
  )
}
