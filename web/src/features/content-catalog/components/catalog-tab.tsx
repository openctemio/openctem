'use client'

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import type { ContentPackageListItem } from '@/lib/api/generated'
import { Badge } from '@/components/ui/badge'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { DataTable, ErrorState, StackedCell } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { useListParams } from '@/hooks/use-list-params'
import { useContentPackages } from '../api'
import { CONTENT_TYPES } from '../lib'

export function CatalogTab({ onOpen }: { onOpen: (packageId: string) => void }) {
  const { t } = useTranslation()
  const list = useListParams({ filters: { type: '', installed: '' } })
  const q = list.searchTerm
  const type = (CONTENT_TYPES as readonly string[]).includes(list.filters.type)
    ? list.filters.type
    : ''
  const installed =
    list.filters.installed === 'true' || list.filters.installed === 'false'
      ? list.filters.installed
      : ''
  const packages = useContentPackages({
    type,
    q,
    installed,
    page: list.page,
    perPage: list.perPage,
  })

  const columns = useMemo<ColumnDef<ContentPackageListItem>[]>(
    () => [
      {
        id: 'package',
        header: t('contentCatalog.col.package', 'Package'),
        cell: ({ row }) => (
          <StackedCell
            primary={row.original.latest?.title || row.original.latest?.package_id}
            secondary={row.original.latest?.package_id}
          />
        ),
      },
      {
        id: 'type',
        header: t('contentCatalog.col.type', 'Type'),
        cell: ({ row }) =>
          row.original.latest?.type ? (
            <Badge variant="outline">
              {t(`contentCatalog.type.${row.original.latest.type}`, row.original.latest.type)}
            </Badge>
          ) : null,
      },
      {
        id: 'latest',
        header: t('contentCatalog.col.latest', 'Latest'),
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {row.original.latest?.version}
            {(row.original.versions ?? 0) > 1 && (
              <span className="ms-1 font-sans text-xs text-muted-foreground">
                {t('contentCatalog.versionsCount', '({n} versions)', {
                  n: row.original.versions ?? 0,
                })}
              </span>
            )}
          </span>
        ),
      },
      {
        id: 'tier',
        header: t('contentCatalog.perm.tier', 'Tier'),
        cell: ({ row }) => (
          <span className="font-mono text-sm">{row.original.latest?.permissions?.tier}</span>
        ),
      },
      {
        id: 'installed',
        header: t('contentCatalog.col.installed', 'Installed'),
        cell: ({ row }) => {
          const ins = row.original.install
          if (!ins) return <EmptyCell />
          return (
            <span className="flex flex-wrap items-center gap-1">
              <Badge variant={ins.status === 'revoked' ? 'destructive' : 'secondary'}>
                {ins.installed?.version}
              </Badge>
              {ins.pinned && (
                <Badge variant="outline">{t('contentCatalog.pinned', 'Pinned')}</Badge>
              )}
            </span>
          )
        },
      },
    ],
    [t]
  )

  if (packages.error) {
    return (
      <ErrorState
        title={t('contentCatalog.catalogWhat', 'the catalog')}
        error={packages.error}
        onRetry={() => void packages.mutate()}
      />
    )
  }

  return (
    <DataTable
      columns={columns}
      data={packages.data?.data ?? []}
      getRowId={(p) => p.latest?.package_id ?? ''}
      isLoading={packages.isLoading}
      showSearch={false}
      showColumnToggle={false}
      showSelectionCount={false}
      mobileCards
      onRowClick={(p) => p.latest?.package_id && onOpen(p.latest.package_id)}
      emptyMessage={t('contentCatalog.emptyCatalog', 'No package matches')}
      manualPagination
      pageCount={Math.max(1, Math.ceil((packages.data?.total ?? 0) / list.perPage))}
      rowCount={packages.data?.total ?? 0}
      pagination={list.pagination}
      onPaginationChange={list.setPagination}
      search={{
        value: list.q,
        onChange: list.setSearch,
        placeholder: t('contentCatalog.search', 'Search packages…'),
        inputProps: { maxLength: 100 },
      }}
      toolbarStart={
        <>
          <FilterSelect
            label={t('contentCatalog.col.type', 'Type')}
            value={type || ''}
            onChange={(v) => list.setFilter('type', v)}
            options={CONTENT_TYPES.map((k) => ({
              value: k,
              label: t(`contentCatalog.type.${k}`, k),
            }))}
          />
          <FilterSelect
            label={t('contentCatalog.col.installed', 'Installed')}
            value={installed || ''}
            onChange={(v) => list.setFilter('installed', v)}
            options={[
              { value: 'true', label: t('contentCatalog.filter.installed', 'Installed') },
              { value: 'false', label: t('contentCatalog.filter.notInstalled', 'Not installed') },
            ]}
          />
        </>
      }
    />
  )
}
