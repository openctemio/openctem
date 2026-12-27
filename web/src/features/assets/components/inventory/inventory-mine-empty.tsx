'use client'

/**
 * The asset list's empty state with "Mine" on and nothing owned: how a
 * person becomes an owner, and a way back to every asset
 * (server/docs/specs/assets-i-own.md).
 */

import { UserCheck } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { EmptyState } from '@/features/shared/components/empty-state'
import { useTranslation } from '@/context/i18n-provider'
import type { InventoryFilters } from '../../lib/inventory-url'

/** True when the list shows "Mine", has settled, and holds nothing. */
export function showsMineEmpty(
  filters: Pick<InventoryFilters, 'ownedBy'>,
  total: number,
  loading: boolean
): boolean {
  return filters.ownedBy === 'me' && total === 0 && !loading
}

export function MineEmptyState({ onShowAll }: { onShowAll: () => void }) {
  const { t } = useTranslation()
  return (
    <EmptyState
      icon={UserCheck}
      title={t('assets.mine.emptyTitle', 'You own no assets yet')}
      description={t(
        'assets.mine.emptyHint',
        "An administrator names owners on an asset's page, or by rules on a group."
      )}
      action={
        <Button variant="outline" size="sm" onClick={onShowAll}>
          {t('assets.hidden.showAll', 'Show all assets')}
        </Button>
      }
    />
  )
}
