'use client'

import type { ReactNode } from 'react'
import { Boxes } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared/components/empty-state'
import { useDataReach, useScopedEmptyText } from '@/features/shared/hooks/use-scoped-empty'

/**
 * The asset list with nothing in it and no filter set. Only someone who sees
 * the whole organization is told that it has no assets, with the ways in;
 * anyone else is told that none are shared with them.
 */
export function InventoryNothingYet({
  canWrite,
  addButton,
}: {
  canWrite: boolean
  addButton?: ReactNode
}) {
  const { t } = useTranslation()
  const scoped = useScopedEmptyText('assets', useDataReach())
  if (scoped) {
    return <EmptyState icon={Boxes} title={scoped.title} description={scoped.description} />
  }
  return (
    <EmptyState
      icon={Boxes}
      title={t('assets.inv.emptyNoneTitle', 'No assets in this organization yet')}
      description={t(
        'assets.inv.emptyNoneHint',
        'Add an asset, or set up discovery to find the names, addresses and services your organization exposes.'
      )}
      action={
        canWrite ? (
          <div className="flex flex-wrap justify-center gap-2">
            {addButton}
            <Button variant="outline" size="sm" asChild>
              <Link href="/attack-surface">
                {t('assets.inv.setUpDiscovery', 'Set up discovery')}
              </Link>
            </Button>
          </div>
        ) : undefined
      }
    />
  )
}
