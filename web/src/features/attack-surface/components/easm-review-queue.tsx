'use client'

/**
 * The attribution review queue (RFC-036 §6.4): names the platform found
 * (Certificate Transparency, recon) but could not prove are the
 * organisation's. A reviewer confirms them (scans may then reach them),
 * marks them as someone else's, or keeps them passive, one by one or in bulk.
 *
 * Every row and count comes from GET /api/v1/easm/candidates, which the
 * server narrows to the viewer's data scope. Decisions go through
 * POST /api/v1/easm/candidates/decisions (assets:write), are audited per
 * asset, and an asset the viewer may not act on comes back as not found.
 */

import { useCallback, useEffect, useMemo, useState } from 'react'
import { useUrlFilter } from '@/hooks/use-url-param'
import type { ColumnDef } from '@tanstack/react-table'
import { MoreHorizontal } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ActionMenu } from '@/components/ui/action-menu'
import { DataTable, ErrorState, RelativeTime } from '@/features/shared'
import type { DataTableBulk } from '@/features/shared/components/data-table/data-table-selection'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useListParams } from '@/hooks/use-list-params'
import type { EASMReviewItem } from '@/lib/api/generated'
import { usePermissions, Permission } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import {
  ATTRIBUTION_STATE_CLASS,
  attributionStateLabel,
  describeEvidence,
  reviewHintText,
  reviewNetworkText,
  type AttributionEvidence,
  type AttributionState,
} from '@/features/assets/lib/attribution'
import { AssetPeekLink } from '@/features/assets/components/asset-peek'
import { useEASMReviewQueue } from '../hooks/use-easm-review'
import {
  reportConfirmScope,
  useAttributionBulkDecisions,
} from '@/features/assets/components/attribution-bulk-decisions'
import { ScopeEntryDialog, ScopeFixButtons, type ScopeEntryDraft } from '@/features/scope'
import { useTranslation } from '@/context/i18n-provider'

export { reportConfirmScope }

/**
 * The queue views: what is waiting, and what was rejected (for undo). Each
 * is an entry of the Review page's reasons list; `?tab=rejected` keeps old
 * links working.
 */
export const REVIEW_VIEWS: { id: string; label: string; states: AttributionState[] }[] = [
  { id: 'review', label: 'Awaiting a decision', states: ['needs_review', 'candidate'] },
  { id: 'rejected', label: 'Not ours', states: ['rejected'] },
]

type TFn = ReturnType<typeof useTranslation>['t']

/** "+ 3 services, 2 certificates": the children that follow a host. */
export function childrenText(t: TFn, children: Record<string, number> | undefined): string {
  const parts = Object.entries(children ?? {})
    .filter(([, n]) => n > 0)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([type, n]) =>
      n === 1
        ? t(`attackSurface.queue.child.${type}.one`, `1 ${type.replace(/_/g, ' ')}`, { count: n })
        : t(`attackSurface.queue.child.${type}.other`, `{count} ${type.replace(/_/g, ' ')}`, {
            count: n,
          })
    )
  return parts.length > 0 ? `+ ${parts.join(', ')}` : ''
}

const PAGE_SIZE = 50

function stateOf(item: EASMReviewItem): AttributionState {
  return (item.state ?? 'candidate') as AttributionState
}

export interface EASMReviewQueueProps {
  /** What is waiting (`review`), or the names marked not ours (`rejected`, for undo). */
  view?: 'review' | 'rejected'
  /** Only the names one rule queued (RFC-054 §6.6). */
  reason?: string
  /** The live total, for the pane's head. */
  onTotal?: (total: number | undefined) => void
}

/**
 * The names of one Review reason as a table: why we think each is yours
 * (evidence, resolved from, covered by), the state, how long it waits, and
 * the ownership decisions per row and in bulk (the shared Decide menu).
 */
export function EASMReviewQueue({ view = 'review', reason, onTotal }: EASMReviewQueueProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canDecide = can(Permission.AssetsWrite)
  const canAddScope = can(Permission.ScopeWrite)
  const [searchInput, setSearchInput] = useUrlFilter('q', '')
  const search = useSearchQuery(searchInput).term
  const { pagination, setPagination, setPage } = useListParams({ defaultPageSize: PAGE_SIZE })
  const [selected, setSelected] = useState<EASMReviewItem[]>([])
  const [resetKey, setResetKey] = useState(0)
  const [addDraft, setAddDraft] = useState<ScopeEntryDraft | null>(null)

  const states = REVIEW_VIEWS.find((v) => v.id === view)?.states ?? REVIEW_VIEWS[0].states
  const { page, error, isLoading, mutate } = useEASMReviewQueue({
    states,
    search: search.trim() || undefined,
    reason: view === 'review' ? reason : undefined,
    page: pagination.pageIndex + 1,
    perPage: pagination.pageSize,
  })
  const total = page?.total
  useEffect(() => {
    onTotal?.(error ? undefined : total)
  }, [onTotal, total, error])

  const clearSelection = useCallback(() => {
    setSelected([])
    setResetKey((k) => k + 1)
  }, [])
  const selectedIds = useMemo(
    () => selected.map((s) => s.asset_id).filter((id): id is string => !!id),
    [selected]
  )
  // One action set with Assets › Needs attention: the row's state is never offered.
  const decide = useAttributionBulkDecisions({
    ids: selectedIds,
    exclude: view === 'rejected' ? ['rejected'] : [],
    onDone: () => {
      clearSelection()
      void mutate()
    },
  })
  const decideItems = decide.items
  const bulk: DataTableBulk<EASMReviewItem> | undefined = decide.available
    ? {
        rowLabel: (r) => r.name ?? '',
        checkboxLabel: (r) =>
          t('attackSurface.queue.selectRow', 'Select {name}', { name: r.name ?? '' }),
        noun: (count) => t('attackSurface.queue.selectedNoun', 'names selected', { count }),
        onSelectionChange: (sel) => setSelected(sel?.kind === 'ids' ? sel.rows : []),
        actions: decide.actions,
      }
    : undefined

  const columns = useMemo<ColumnDef<EASMReviewItem>[]>(() => {
    const cols: ColumnDef<EASMReviewItem>[] = []
    cols.push(
      {
        id: 'name',
        header: t('attackSurface.queue.col.name', 'Name'),
        cell: ({ row }) => {
          const kids = childrenText(t, row.original.children)
          return (
            <div className="min-w-0">
              <AssetPeekLink assetId={row.original.asset_id} className="font-medium">
                {row.original.name}
              </AssetPeekLink>
              {kids && <p className="text-xs text-muted-foreground">{kids}</p>}
            </div>
          )
        },
      },
      {
        id: 'state',
        header: t('attackSurface.queue.col.state', 'State'),
        cell: ({ row }) => {
          const st = stateOf(row.original)
          return (
            <Badge variant="outline" className={cn('border-0', ATTRIBUTION_STATE_CLASS[st])}>
              {attributionStateLabel(t, st)}
            </Badge>
          )
        },
      },
      {
        id: 'confidence',
        header: t('attackSurface.queue.col.confidence', 'Confidence'),
        cell: ({ row }) => <span className="tabular-nums">{row.original.confidence ?? 0}</span>,
      },
      {
        id: 'evidence',
        header: t('attackSurface.queue.col.evidence', 'Why it may be yours'),
        cell: ({ row }) => {
          const ev = row.original.evidence ?? []
          if (ev.length === 0)
            return (
              <span className="text-muted-foreground">
                {t('attackSurface.queue.noEvidence', 'No evidence')}
              </span>
            )
          return (
            <ul className="space-y-0.5 text-sm">
              {ev.slice(0, 2).map((e, i) => (
                <li key={i} className="text-muted-foreground">
                  {describeEvidence(t, e as AttributionEvidence)}
                </li>
              ))}
              {ev.length > 2 && (
                <li className="text-xs text-muted-foreground">
                  {t('attackSurface.queue.moreEvidence', '+{count} more', { count: ev.length - 2 })}
                </li>
              )}
            </ul>
          )
        },
      },
      {
        id: 'covered',
        header: t('attackSurface.queue.col.covered', 'Covered by'),
        cell: ({ row }) => {
          const c = row.original.covered_by
          if (c?.pattern) {
            return (
              <span className="text-sm">
                <code className="break-all">{c.pattern}</code>
                {c.proof === 'verified' && (
                  <span className="ms-1 text-xs text-success">
                    {t('attackSurface.queue.verified', 'verified')}
                  </span>
                )}
              </span>
            )
          }
          // An address: names that resolve to it never grant it (RFC-054
          // §4.3). The server explains why and offers the fixes this caller
          // may take; shared provider space gets none.
          if (row.original.hint) {
            const net = reviewNetworkText(t, row.original.network)
            const from = row.original.resolved_from ?? []
            return (
              <div className="max-w-sm space-y-1 text-xs text-muted-foreground">
                <p>
                  {t('attackSurface.queue.notInScope', 'Not in scope.')}{' '}
                  {reviewHintText(t, row.original.hint)}
                </p>
                {from.length > 0 && (
                  <p>
                    {t('attackSurface.queue.resolvedFrom', 'Resolved from {names}', {
                      names: from.join(', '),
                    })}
                  </p>
                )}
                {net && <p>{net}</p>}
                <ScopeFixButtons fixes={row.original.fixes ?? []} onApplied={() => void mutate()} />
              </div>
            )
          }
          // Nothing covers it: confirming adds its exact entry (where the
          // organization's setting allows); the entry can also be added alone.
          return (
            <span className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
              {t('attackSurface.queue.notInScopeShort', 'Not in scope')}
              {canAddScope && row.original.name && (
                <Button
                  size="sm"
                  variant="link"
                  className="h-auto p-0 text-xs"
                  onClick={() =>
                    setAddDraft({
                      pattern: row.original.name,
                      target_type: row.original.type === 'ip_address' ? 'ip_address' : 'domain',
                    })
                  }
                >
                  {t('attackSurface.queue.addToScope', 'Add to scope')}
                </Button>
              )}
            </span>
          )
        },
      },
      {
        id: 'since',
        header: t('attackSurface.queue.col.since', 'In queue since'),
        cell: ({ row }) =>
          row.original.in_queue_since ? <RelativeTime date={row.original.in_queue_since} /> : null,
      },
      {
        id: 'actions',
        header: () => (
          <span className="sr-only">{t('attackSurface.queue.col.actions', 'Actions')}</span>
        ),
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => {
          const id = row.original.asset_id
          if (!canDecide || !id) return null
          const name = row.original.name ?? ''
          return (
            <ActionMenu
              title={name}
              label={t('common.actionMenu.label', 'Actions for {name}', { name })}
              items={decideItems([id])}
              trigger={
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={t('common.actionMenu.label', 'Actions for {name}', { name })}
                >
                  <MoreHorizontal className="h-4 w-4" aria-hidden />
                </Button>
              }
            />
          )
        },
      }
    )
    return cols
  }, [canDecide, canAddScope, setAddDraft, mutate, decideItems, t])

  if (error) {
    return (
      <ErrorState
        title={t('attackSurface.queue.errorTitle', 'the attack surface items')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }

  return (
    <div className="space-y-4">
      <DataTable
        columns={columns}
        data={page?.data ?? []}
        getRowId={(r) => r.asset_id ?? r.name ?? ''}
        manualPagination
        rowCount={page?.total ?? 0}
        pageCount={Math.max(1, Math.ceil((page?.total ?? 0) / pagination.pageSize))}
        pagination={pagination}
        onPaginationChange={setPagination}
        bulk={bulk}
        resetSelectionKey={`${view}:${search}:${reason}:${pagination.pageIndex}:${resetKey}`}
        showSearch={false}
        search={{
          value: searchInput,
          onChange: (v) => {
            setSearchInput(v)
            setPage(1)
          },
          placeholder: t('attackSurface.queue.search', 'Search names…'),
        }}
        isLoading={isLoading}
        emptyMessage={
          view === 'review'
            ? t('attackSurface.queue.emptyReview', 'Nothing waits for a decision')
            : t('attackSurface.queue.emptyRejected', 'No rejected assets')
        }
        emptyDescription={
          view === 'review'
            ? t(
                'attackSurface.queue.emptyReviewDescription',
                'Every discovered name has a decision, or none has been found yet.'
              )
            : undefined
        }
      />
      <ScopeEntryDialog
        open={addDraft !== null}
        draft={addDraft ?? undefined}
        onOpenChange={(o) => !o && setAddDraft(null)}
        onCreated={() => void mutate()}
      />
      {decide.dialogs}
      {!canDecide && (page?.total ?? 0) > 0 && (
        <p className="text-sm text-muted-foreground">
          {t(
            'scope.review.readOnly',
            'You can view these items. Deciding ownership needs permission to edit assets.'
          )}
        </p>
      )}
    </div>
  )
}
