'use client'

/**
 * "Assets I own" on My Work (server/docs/specs/assets-i-own.md): opens the
 * asset list with "Mine" on. Its count is the total of the very read the
 * list makes (only the page size differs), so the two cannot differ. It
 * loads after the page and is left out at 0, while loading, on a failed read
 * and without assets:read (no read is made then).
 */

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions'
import { formatTotal } from '@/features/shared/lib/capped-count'
import { useAssets } from '@/features/assets/hooks/use-assets'
import { toSearchFilters } from '@/features/assets/lib/inventory-search-filters'

export const OWNED_ASSETS_HREF = '/assets?owned_by=me'

export interface OwnedAssetCount {
  total: number
  /** The count stopped at `total`: the person owns more. */
  capped: boolean
}

/**
 * The number of assets the person owns, or undefined while it loads, when it
 * is 0, when the read fails and without assets:read. No read is made without
 * assets:read, nor before `enabled` (the page's own content has arrived).
 */
export function useOwnedAssetCount(enabled = true): OwnedAssetCount | undefined {
  const { hasPermission } = usePermissions()
  const canRead = hasPermission(Permission.AssetsRead)
  const { total, totalCapped, isLoading, isError, hasLoaded } = useAssets({
    ...toSearchFilters({ ownedBy: 'me' }),
    pageSize: 1,
    skip: !canRead || !enabled,
  })
  if (!canRead || !enabled || isLoading || isError || !hasLoaded || total <= 0) return undefined
  return { total, capped: totalCapped }
}

export function OwnedAssetsLinkButton({ count }: { count: OwnedAssetCount }) {
  const { t } = useTranslation()
  return (
    <Button variant="outline" size="sm" asChild>
      <Link href={OWNED_ASSETS_HREF}>
        {t('myWork.ownedAssets', 'Assets I own')}
        <span className="tabular-nums">{formatTotal(count.total, count.capped, t)}</span>
      </Link>
    </Button>
  )
}

/** The link with its own count: nothing until there is one. */
export function OwnedAssetsLink() {
  const count = useOwnedAssetCount()
  return count ? <OwnedAssetsLinkButton count={count} /> : null
}
