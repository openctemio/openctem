'use client'

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useCallback, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Plus, Waypoints } from 'lucide-react'
import { toast } from 'sonner'
import { Main } from '@/components/layout'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  DataTableRowActions,
  EmptyState,
  FilterSelect,
  MetricStrip,
  PageHeader,
  PageStack,
  RelativeTime,
  StackedCell,
  type MetricStripItem,
} from '@/features/shared'
import { ListToolbarTitle } from '@/features/shared/components/list-title-row'
import { useUrlFilter } from '@/hooks/use-url-param'
import { useListParams } from '@/hooks/use-list-params'
import { AssetTypeIcon } from '@/features/assets/lib/asset-type-icon'
import {
  deleteTargetMapping,
  updateTargetMapping,
  useTargetMappingStats,
  useTargetMappingTypes,
  useTargetMappings,
} from '@console/features/admin-console/api/use-target-mappings'
import { AdminConfirmDialog } from '@console/features/admin-console/components/admin-confirm-dialog'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { TargetMappingRegistryPanel } from '@console/features/admin-console/components/target-mapping-registry-panel'
import { TargetMappingDialog } from '@console/features/admin-console/components/target-mapping-dialog'
import { useTargetTypeText } from '@console/features/admin-console/lib/target-mappings'
import { type TargetMapping, adminHas } from '@console/features/admin-console/types'
import { useTranslation } from '@/context/i18n-provider'

const PAGE_SIZES = [20, 50, 100]

function withStoredValues(
  options: { value: string; label: string }[],
  stored: Record<string, number> | undefined,
  label: (v: string) => string
) {
  const extra = Object.keys(stored ?? {})
    .filter((v) => !options.some((o) => o.value === v))
    .map((v) => ({ value: v, label: label(v) }))
  return [...options, ...extra].sort((a, b) => a.label.localeCompare(b.label))
}

type Pending =
  { kind: 'toggle'; mapping: TargetMapping } | { kind: 'delete'; mapping: TargetMapping }

export default function TargetMappingsPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const text = useTargetTypeText()
  const types = useTargetMappingTypes().data
  const pairLabel = (m: TargetMapping) =>
    `${text.label(m.target_type)} → ${text.asset(m.asset_type)}`
  // The API is the authority (every change needs a super admin, a step-up and
  // a reason); this only decides which controls to show.
  const canWrite = adminHas(me, 'platform.content.manage')

  const [targetType, setTargetType] = useUrlFilter('target_type', '')
  const [assetType, setAssetType] = useUrlFilter('asset_type', '')
  const [status, setStatus] = useUrlFilter('status', '')
  const listParams = useListParams({ pageSizes: PAGE_SIZES, defaultPageSize: 50 })
  const { page, perPage } = listParams
  const filtered = !!(targetType || assetType || status)

  const list = useTargetMappings({ targetType, assetType, status, page, perPage })
  const stats = useTargetMappingStats()

  const [dialog, setDialog] = useState<{ mapping: TargetMapping | null } | null>(null)
  const [pending, setPending] = useState<Pending | null>(null)

  const refresh = useCallback(() => {
    void list.mutate()
    void stats.mutate()
  }, [list, stats])

  const resetPage = () => listParams.setPage(1)
  const toggleStatus = (next: string) => {
    setStatus(status === next ? '' : next)
    resetPage()
  }

  // The dialog shows a refusal (a rejected code, a missing reason) and stays
  // open, so this only throws.
  const confirm = async (reason: string) => {
    if (!pending) return
    if (pending.kind === 'delete') {
      await deleteTargetMapping(pending.mapping.id, reason)
      toast.success(
        t('admin.scanningTargetMappingsPage.deleted', '{pair} deleted', {
          pair: pairLabel(pending.mapping),
        })
      )
    } else {
      await updateTargetMapping(pending.mapping.id, {
        is_active: !pending.mapping.is_active,
        reason,
      })
      toast.success(
        pending.mapping.is_active
          ? t('admin.scanningTargetMappingsPage.deactivated', '{pair} deactivated', {
              pair: pairLabel(pending.mapping),
            })
          : t('admin.scanningTargetMappingsPage.activated', '{pair} activated', {
              pair: pairLabel(pending.mapping),
            })
      )
    }
    refresh()
  }

  const s = stats.data
  // Filter choices: every accepted value plus any older value still stored, so
  // every row stays reachable through the filters.
  const targetFilterOptions = withStoredValues(
    (types?.target_types ?? []).map((v) => ({ value: v, label: text.label(v) })),
    s?.by_target_type,
    text.label
  )
  const assetFilterOptions = withStoredValues(
    (types?.asset_types ?? []).map((v) => ({ value: v, label: text.asset(v) })),
    s?.by_asset_type,
    text.asset
  )
  const metrics: MetricStripItem[] = [
    {
      key: 'total',
      label: t('admin.scanningTargetMappingsPage.mappings', 'Mappings'),
      value: s?.total ?? '—',
      active: !status,
      isDefault: true,
      onClick: () => {
        setStatus('')
        resetPage()
      },
    },
    {
      key: 'active',
      label: t('admin.scanningTargetMappingsPage.active', 'Active'),
      value: s?.active_count ?? '—',
      onClick: () => toggleStatus('active'),
      active: status === 'active',
    },
    {
      key: 'inactive',
      label: t('admin.scanningTargetMappingsPage.inactive', 'Inactive'),
      value: s?.inactive_count ?? '—',
      hint: t(
        'admin.scanningTargetMappingsPage.ignoredBySmartFiltering',
        'Ignored by smart filtering'
      ),
      onClick: () => toggleStatus('inactive'),
      active: status === 'inactive',
    },
  ]

  const columns = useMemo<ColumnDef<TargetMapping>[]>(() => {
    const cols: ColumnDef<TargetMapping>[] = [
      {
        accessorKey: 'target_type',
        header: t('admin.scanningTargetMappingsPage.targetType', 'Target type'),
        enableSorting: false,
        // The target type is the row's name: its label, then what it means
        // on a line under it. It stays in view while the table scrolls sideways.
        meta: {
          kind: 'name',
          pin: 'start',
          minWidth: 200,
          label: t('admin.scanningTargetMappingsPage.targetType', 'Target type'),
        },
        cell: ({ row }) => {
          const hint = text.hint(row.original.target_type)
          // The meaning on a line under the label, wrapping, never cut beside it.
          return (
            <span className="block min-w-0" title={hint || undefined}>
              <StackedCell
                primary={text.label(row.original.target_type)}
                secondary={hint}
                secondaryLines={2}
              />
            </span>
          )
        },
      },
      {
        accessorKey: 'asset_type',
        header: t('admin.scanningTargetMappingsPage.assetType', 'Asset type'),
        enableSorting: false,
        meta: {
          kind: 'text',
          width: 184,
          label: t('admin.scanningTargetMappingsPage.assetType', 'Asset type'),
        },
        cell: ({ row }) => (
          <span className="flex min-w-0 items-center gap-2">
            <AssetTypeIcon
              type={row.original.asset_type}
              className="size-4 shrink-0 text-muted-foreground"
            />
            <span className="truncate">{text.asset(row.original.asset_type)}</span>
          </span>
        ),
      },
      {
        accessorKey: 'priority',
        header: t('admin.scanningTargetMappingsPage.priority', 'Priority'),
        enableSorting: false,
        meta: {
          kind: 'number',
          width: 144,
          label: t('admin.scanningTargetMappingsPage.priority', 'Priority'),
        },
        cell: ({ row }) => (
          <span className="flex items-center gap-2">
            <span className="tabular-nums">{row.original.priority}</span>
            {row.original.is_primary && (
              <Badge variant="secondary">
                {t('admin.scanningTargetMappingsPage.primary', 'Primary')}
              </Badge>
            )}
          </span>
        ),
      },
      {
        accessorKey: 'is_active',
        header: t('admin.scanningTargetMappingsPage.status', 'Status'),
        enableSorting: false,
        meta: {
          kind: 'status',
          width: 120,
          label: t('admin.scanningTargetMappingsPage.status', 'Status'),
        },
        cell: ({ row }) =>
          row.original.is_active ? (
            <Badge variant="secondary">
              {t('admin.scanningTargetMappingsPage.active', 'Active')}
            </Badge>
          ) : (
            <Badge variant="outline">
              {t('admin.scanningTargetMappingsPage.inactive', 'Inactive')}
            </Badge>
          ),
      },
      {
        accessorKey: 'description',
        header: t('admin.scanningTargetMappingsPage.description', 'Description'),
        enableSorting: false,
        meta: {
          kind: 'text',
          width: 240,
          hideBelow: 1100,
          label: t('admin.scanningTargetMappingsPage.description', 'Description'),
        },
        cell: ({ row }) =>
          row.original.description ? (
            <span className="block truncate" title={row.original.description}>
              {row.original.description}
            </span>
          ) : (
            <EmptyCell
              title={t('admin.scanningTargetMappingsPage.noDescription', 'No description')}
            />
          ),
      },
      {
        accessorKey: 'updated_at',
        header: t('admin.scanningTargetMappingsPage.updated', 'Updated'),
        enableSorting: false,
        meta: {
          kind: 'datetime-recent',
          width: 152,
          hideBelow: 900,
          label: t('admin.scanningTargetMappingsPage.updated', 'Updated'),
        },
        cell: ({ row }) => <RelativeTime date={row.original.updated_at} />,
      },
    ]
    if (canWrite) {
      cols.push({
        id: 'actions',
        header: '',
        enableSorting: false,
        meta: { kind: 'actions' },
        cell: ({ row }) => {
          const m = row.original
          return (
            <DataTableRowActions
              label={t(
                'admin.scanningTargetMappingsPage.rowActions',
                'Actions for the mapping {pair}',
                {
                  pair: `${text.label(m.target_type)} → ${text.asset(m.asset_type)}`,
                }
              )}
              actions={[
                {
                  label: t('admin.scanningTargetMappingsPage.edit', 'Edit'),
                  onClick: () => setDialog({ mapping: m }),
                },
                {
                  label: m.is_active
                    ? t('admin.scanningTargetMappingsPage.deactivate', 'Deactivate')
                    : t('admin.scanningTargetMappingsPage.activate', 'Activate'),
                  onClick: () => setPending({ kind: 'toggle', mapping: m }),
                },
                {
                  label: t('admin.scanningTargetMappingsPage.delete', 'Delete'),
                  onClick: () => setPending({ kind: 'delete', mapping: m }),
                  destructive: true,
                  separatorBefore: true,
                },
              ]}
            />
          )
        },
      })
    }
    return cols
  }, [canWrite, t, text])

  const newButton = canWrite ? (
    <Button size="sm" onClick={() => setDialog({ mapping: null })}>
      <Plus className="me-2 size-4" />
      {t('admin.scanningTargetMappingsPage.newMapping', 'New mapping')}
    </Button>
  ) : null

  const total = list.data?.total ?? 0
  const clearFilters = () => {
    setTargetType('')
    setAssetType('')
    setStatus('')
    resetPage()
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('admin.scanningTargetMappingsPage.targetMappings', 'Target mappings')}
          description={t(
            'admin.scanningTargetMappingsPage.whichAssetTypesEachScanner',
            'Custom pairs that let a scanner target type scan more asset types. The built-in pairs come from the asset type catalog and are listed below.'
          )}
        >
          {newButton}
        </PageHeader>
        {/* On a phone the list comes first: the strip's status filters follow it
            (their two rows would push the first card below the fold). */}
        <MetricStrip items={metrics} loading={stats.isLoading} listFirst />
        <DataTable
          // The view name leads the toolbar row: the filters (on a phone, the
          // Filters button) and Display share its line.
          toolbarTitle={
            <ListToolbarTitle
              title={
                status === 'active'
                  ? t('admin.scanningTargetMappingsPage.viewActive', 'Active mappings')
                  : status === 'inactive'
                    ? t('admin.scanningTargetMappingsPage.viewInactive', 'Inactive mappings')
                    : t('admin.scanningTargetMappingsPage.viewAll', 'All custom mappings')
              }
            />
          }
          // When the table scrolls sideways the row menu stays in view.
          pinActions
          columns={columns}
          data={list.data?.data ?? []}
          caption={t('admin.scanningTargetMappingsPage.targetMappings', 'Target mappings')}
          getRowId={(m) => m.id}
          error={list.error}
          onRetry={refresh}
          errorTitle={t('admin.scanningTargetMappingsPage.targetMappings2', 'target mappings')}
          // The first read: skeleton rows under a toolbar that stays mounted.
          isLoading={list.isLoading && !list.data}
          isRefreshing={!!list.isValidating && !!list.data}
          refreshingLabel={t('admin.scanningTargetMappingsPage.refreshing', 'Refreshing mappings')}
          showSearch={false}
          showSelectionCount={false}
          mobileCards
          isFiltered={filtered}
          onClearFilters={clearFilters}
          emptyState={{
            nothingYet: (
              <EmptyState
                icon={Waypoints}
                title={t('admin.targetMappings.emptyTitle', 'No custom mappings')}
                description={t(
                  'admin.targetMappings.empty',
                  'No custom mappings. The built-in pairs already cover the standard asset types; add a mapping only when a scanner needs one more.'
                )}
                action={newButton}
              />
            ),
            noMatch: {
              title: t(
                'admin.scanningTargetMappingsPage.noMappingMatchesTheseFilters',
                'No mapping matches these filters'
              ),
            },
          }}
          manualPagination
          pageCount={list.data?.total_pages ?? 1}
          rowCount={total}
          pageSizeOptions={PAGE_SIZES}
          pagination={{ pageIndex: page - 1, pageSize: perPage }}
          onPaginationChange={listParams.setPagination}
          paginationNoun={t('admin.scanningTargetMappingsPage.noun', 'mappings')}
          toolbarStart={
            <>
              <FilterSelect
                label={t('admin.scanningTargetMappingsPage.targetType', 'Target type')}
                value={targetType}
                foldLabel
                allLabel={t('admin.scanningTargetMappingsPage.allTargetTypes', 'All target types')}
                options={targetFilterOptions}
                onChange={(v) => {
                  setTargetType(v)
                  resetPage()
                }}
              />
              <FilterSelect
                label={t('admin.scanningTargetMappingsPage.assetType', 'Asset type')}
                value={assetType}
                foldLabel
                allLabel={t('admin.scanningTargetMappingsPage.allAssetTypes', 'All asset types')}
                options={assetFilterOptions}
                onChange={(v) => {
                  setAssetType(v)
                  resetPage()
                }}
              />
            </>
          }
        />

        {/* Drawn once the list is known: it sits under the list, so it never
            moves when the rows arrive. */}
        {(list.data || list.error) && <TargetMappingRegistryPanel />}

        {dialog && (
          <TargetMappingDialog
            key={dialog.mapping?.id ?? 'new'}
            open
            onOpenChange={(open) => !open && setDialog(null)}
            mapping={dialog.mapping}
            defaultTargetType={targetType || undefined}
            onSaved={refresh}
          />
        )}

        {pending && (
          <AdminConfirmDialog
            reasonPlaceholder={
              pending.kind === 'delete'
                ? t(
                    'admin.targetMappings.reasonDelete',
                    'Replaced by the built-in pair, change 2231'
                  )
                : t(
                    'admin.targetMappings.reasonToggle',
                    'Paused while the new scanner version is checked, change 2231'
                  )
            }
            key={`${pending.kind}-${pending.mapping.id}`}
            open
            onOpenChange={(open) => !open && setPending(null)}
            title={
              pending.kind === 'delete'
                ? t('confirm.targetMapping.deleteTitle', 'Delete the target mapping {pair}?', {
                    pair: pairLabel(pending.mapping),
                  })
                : pending.mapping.is_active
                  ? t(
                      'confirm.targetMapping.deactivateTitle',
                      'Deactivate the target mapping {pair}?',
                      { pair: pairLabel(pending.mapping) }
                    )
                  : t(
                      'confirm.targetMapping.activateTitle',
                      'Activate the target mapping {pair}?',
                      { pair: pairLabel(pending.mapping) }
                    )
            }
            description={
              pending.kind === 'delete'
                ? t(
                    'confirm.targetMapping.deleteDesc',
                    'Scanners that only reach {type} assets through it will skip them, in every organization. To pause it instead, deactivate it.',
                    { type: text.asset(pending.mapping.asset_type) }
                  )
                : pending.mapping.is_active
                  ? t(
                      'confirm.targetMapping.deactivateDesc',
                      'It is kept but ignored: scanners that only reach these assets through it will skip them, in every organization.'
                    )
                  : t(
                      'confirm.targetMapping.activateDesc',
                      'It is used again when scans are filtered, in every organization.'
                    )
            }
            confirmLabel={
              pending.kind === 'delete'
                ? t('confirm.delete', 'Delete')
                : pending.mapping.is_active
                  ? t('confirm.targetMapping.deactivate', 'Deactivate')
                  : t('confirm.targetMapping.activate', 'Activate')
            }
            destructive={pending.kind === 'delete' || pending.mapping.is_active}
            onConfirm={({ reason }) => confirm(reason)}
          />
        )}
      </PageStack>
    </Main>
  )
}
