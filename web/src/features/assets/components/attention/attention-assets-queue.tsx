'use client'

/**
 * Assets › Needs attention, an asset reason (research/233 D8, 242 D3): the
 * assets that weaken priority, ownership or coverage, each reason a fixed
 * filter of the inventory (same list API, same data scope, same table and
 * bulk bar), drawn in the reason's pane of the Needs attention decision
 * queue. The scoping reasons lead the bulk bar with the ownership decisions
 * (Ours, Watch only, Not ours); every bulk change re-reads the reasons'
 * counts.
 */

import { useEffect, useMemo } from 'react'
import { useSWRConfig } from 'swr'
import { ArrowRight, MoreHorizontal } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { ErrorState, NoAccessState, usePhoneSelectMode } from '@/features/shared'
import { DecisionQueueHeader, QueueEmpty } from '@/features/shared/components/queue'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { useListParams } from '@/hooks/use-list-params'
import { accessStateOf } from '@/lib/api/access-state'
import { Permission, usePermissions } from '@/lib/permissions'
import { safeHref } from '@/lib/safe-href'
import { useAssets, type AssetSearchFilters } from '../../hooks/use-assets'
import {
  attributionQuery,
  serializeInventoryFilters,
  SORT_FIELDS,
  type InventoryFilters,
} from '../../lib/inventory-url'
import { ATTENTION_FILTERS, type AttentionReason } from './attention-filters'
import { refreshAttentionCounts } from './use-attention-count'
import { useInventoryTableBulk } from '../inventory/inventory-bulk-bar'
import { InventoryTable } from '../inventory/inventory-table'

export { ATTENTION_FILTERS, type AttentionReason }

/** Riskiest first: the order of every Needs attention queue at rest. */
const DEFAULT_SORT = '-risk_score'

/** The reasons whose job is an ownership decision. */
const DECISION_REASONS: readonly AttentionReason[] = ['validate_primary', 'decide_monitoring']

export function AttentionAssetsQueue({ reason }: { reason: AttentionReason }) {
  const { t } = useTranslation()
  return (
    <AssetsQueue
      key={reason}
      base={ATTENTION_FILTERS[reason]}
      decisions={DECISION_REASONS.includes(reason)}
      ownerConfirmation={reason === 'owner_not_confirmed'}
      emptyTitle={t('assets.attention.empty', 'Nothing needs attention here')}
      emptyHint={t('assets.attention.emptyHint', 'Every asset you can see has this covered.')}
    />
  )
}

interface AssetsQueueProps {
  /** The queue's fixed filter: the list here and the inventory link agree. */
  base: InventoryFilters
  /** The bulk bar leads with the ownership decisions (Ours, Watch only, Not ours). */
  decisions?: boolean
  /** The bulk bar leads with the owner's answer (Yes, mine / Not mine). */
  ownerConfirmation?: boolean
  /** What an empty queue says (it is done). */
  emptyTitle: string
  emptyHint: string
}

/**
 * One fixed filter of the inventory as a queue: the same list API, data
 * scope, table and bulk bar, a header with the count and an "Open in the
 * inventory" link. Needs attention and Scope's Not decided view use it.
 */
export function AssetsQueue({
  base,
  decisions = false,
  ownerConfirmation = false,
  emptyTitle,
  emptyHint,
}: AssetsQueueProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canWrite = can(Permission.AssetsWrite)
  const isPhone = useIsMobile()
  const { mutate: globalMutate } = useSWRConfig()
  // Page, size and sort live in the address, so a queue position can be
  // linked to and survives a reload (riskiest first by default).
  const list = useListParams({
    sortFields: Object.values(SORT_FIELDS),
    defaultSort: DEFAULT_SORT,
  })
  const { page, perPage: pageSize, sort, searchTerm } = list

  const query = useMemo<AssetSearchFilters>(
    () => ({
      ...base,
      search: searchTerm || undefined,
      attribution: attributionQuery(base),
      withTriage: true,
      sort,
      page,
      pageSize,
    }),
    [base, searchTerm, sort, page, pageSize]
  )
  const { assets, total, totalCapped, isLoading, hasLoaded, error, mutate } = useAssets(query)
  // The first read draws skeleton rows; a later one keeps the rows on screen.
  const firstLoad = isLoading && !hasLoaded
  const noAccess = !!error && accessStateOf(error) === 'no_access'

  // The table draws the checkbox column and the bulk bar; a new page, size,
  // sort or queue starts with nothing selected.
  const tableBulk = useInventoryTableBulk({
    canWrite,
    decisions,
    ownerConfirmation,
    onDone: () => {
      void mutate()
      refreshAttentionCounts(globalMutate)
    },
  })
  const clearSelection = tableBulk.clear
  useEffect(() => {
    clearSelection()
  }, [base, page, pageSize, sort, searchTerm, clearSelection])
  // Phone cards have no header checkbox: "Select" is in the queue's More.
  const phoneSelect = usePhoneSelectMode(isPhone && !!tableBulk.bulk)

  if (noAccess) {
    return (
      <NoAccessState
        title={t('assets.overview.title', 'Assets')}
        permission={Permission.AssetsRead}
      />
    )
  }

  const inventoryHref =
    safeHref(`/assets?${serializeInventoryFilters(base).toString()}`) ?? '/assets'
  const inventoryLabel = t('assets.attention.openInInventory', 'Open in the inventory')
  // A phone has one More (the inventory link and Select); a wider screen
  // shows the link as a button.
  const phoneItems: ActionMenuEntry[] = [
    { id: 'inventory', label: inventoryLabel, href: inventoryHref },
    ...(phoneSelect.item ? [phoneSelect.item] : []),
  ]
  const actions = isPhone ? (
    <ActionMenu
      title={inventoryLabel}
      label={t('assets.inventoryPage.moreActions', 'More actions')}
      items={phoneItems}
      trigger={
        <Button
          variant="outline"
          size="icon"
          aria-label={t('assets.inventoryPage.moreActions', 'More actions')}
        >
          <MoreHorizontal className="h-4 w-4" aria-hidden />
        </Button>
      }
    />
  ) : (
    <Button asChild variant="outline">
      <Link href={inventoryHref}>
        {inventoryLabel}
        <ArrowRight className="ms-1.5 h-3.5 w-3.5 rtl:rotate-180" aria-hidden />
      </Link>
    </Button>
  )

  return (
    <>
      <DecisionQueueHeader
        count={firstLoad || error ? undefined : total}
        failed={!!error}
        capped={totalCapped}
        actions={actions}
      />
      <InventoryTable
        assets={assets}
        total={total}
        totalCapped={totalCapped}
        page={page}
        pageSize={pageSize}
        sort={sort}
        onPageChange={(p, size) => list.setPagination({ pageIndex: p - 1, pageSize: size })}
        onSortChange={(next) =>
          list.setSorting(next ? [{ id: next.replace(/^-/, ''), desc: next.startsWith('-') }] : [])
        }
        // The queue's search, as on the inventory: the toolbar holds it with
        // the Display menu, so the list starts under one toolbar row.
        search={{
          value: list.q,
          onChange: list.setSearch,
          placeholder: isPhone
            ? t('assets.inventoryPage.searchShort', 'Search assets…')
            : t('assets.inventoryPage.search', 'Search name, description or alias…'),
          label: t('assets.inventoryPage.searchAria', 'Search assets'),
        }}
        onClearFilters={() => list.setSearch('')}
        isLoading={firstLoad}
        isRefreshing={isLoading && hasLoaded}
        // A failed read keeps the queue's header; the table says what failed.
        errorState={
          error ? (
            <ErrorState
              title={t('assets.inventoryPage.errorTitle', 'assets')}
              error={error}
              onRetry={() => void mutate()}
            />
          ) : undefined
        }
        bulk={tableBulk.bulk}
        selectMode={phoneSelect.selectMode}
        resetSelectionKey={tableBulk.resetKey}
        onAssetUpdated={() => void mutate()}
        hasFilters={Boolean(searchTerm)}
        // An empty queue is done (the same block as the other queues); with
        // a search it is "no match", with Clear filters.
        emptyState={{
          nothingYet: <QueueEmpty kind="nothing-waiting" title={emptyTitle} hint={emptyHint} />,
        }}
      />
      {tableBulk.dialogs}
    </>
  )
}
