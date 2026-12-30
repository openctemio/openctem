'use client'

import { useCallback, useMemo, useState } from 'react'
import Link from '@/components/link'
import type { ColumnDef } from '@tanstack/react-table'
import { Globe, ShieldX } from 'lucide-react'
import { Main } from '@/components/layout'
import {
  DataTable,
  EmptyState,
  ErrorState,
  MetricStrip,
  PageHeader,
  RelativeTime,
  FilterSelect,
  PageStack,
  StackedCell,
  type MetricStripItem,
} from '@/features/shared'
import { PageLead } from '@/features/shared/components/page-lead'
import { ListCount } from '@/features/shared/components/list-title-row'
import { AttackSurfaceSectionTabs } from '@/features/attack-surface'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { FilterToggle } from '@/features/shared/components/filter-toggle'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'
import { useUrlFilter } from '@/hooks/use-url-param'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { Permission, useHasPermission } from '@/lib/permissions'
import { useTranslation } from '@/context/i18n-provider'
import type {
  WebOriginResponse,
  WebPathCatalogEntry,
  WebPathPatternResponse,
} from '@/lib/api/generated'
import {
  useWebEndpointEvents,
  useWebEndpointStats,
  useWebEndpoints,
  useWebOrigins,
  useWebPathCatalog,
  useWebPathPatterns,
} from '../api/use-web-surface'
import { isWebSurfaceTab, type EndpointFilters, type WebSurfaceTab } from '../lib/web-surface-url'
import { CatalogBadge, PathText } from './web-surface-badges'
import { EVENT_KINDS, num, useEndpointColumns, useEventColumns } from './web-surface-columns'
import { EndpointSheet } from './endpoint-sheet'
import { useSearchQuery } from '@/hooks/use-search-query'
import { DEFAULT_TABLE_PAGE_SIZE, TABLE_PAGE_SIZES, isPhonePageSize } from '@/lib/page-size-options'

// The shared sizes, and 20 for links from before they were one set.
const PAGE_SIZES = [...TABLE_PAGE_SIZES, 20]

const TAB_LABEL: Record<WebSurfaceTab, string> = {
  origins: 'Origins',
  endpoints: 'Endpoints',
  patterns: 'Path patterns',
  changes: 'Changes',
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'ANY']
const KINDS = ['page', 'api', 'form', 'script', 'graphql', 'websocket', 'other']

function usePaging(prefix: string) {
  const [pageParam, setPageParam] = useUrlFilter(`${prefix}page`, '1')
  const [perPageParam, setPerPageParam] = useUrlFilter(
    `${prefix}per_page`,
    String(DEFAULT_TABLE_PAGE_SIZE)
  )
  const pagination = useMemo(
    () => ({
      pageIndex: Math.max(0, (parseInt(pageParam, 10) || 1) - 1),
      pageSize:
        PAGE_SIZES.includes(parseInt(perPageParam, 10)) ||
        isPhonePageSize(parseInt(perPageParam, 10))
          ? parseInt(perPageParam, 10)
          : DEFAULT_TABLE_PAGE_SIZE,
    }),
    [pageParam, perPageParam]
  )
  const setPagination = useCallback(
    (next: { pageIndex: number; pageSize: number }) => {
      setPageParam(String(next.pageIndex + 1))
      setPerPageParam(String(next.pageSize))
    },
    [setPageParam, setPerPageParam]
  )
  const page = useMemo(
    () => ({ page: pagination.pageIndex + 1, perPage: pagination.pageSize }),
    [pagination]
  )
  const reset = useCallback(() => setPageParam('1'), [setPageParam])
  return { pagination, setPagination, page, reset }
}

/**
 * Web surface (RFC-056): the origins (http_service assets), the endpoints
 * (method + path template) they serve, the same path across origins, and what
 * changed. Values are scan output: paths render as text, never as links that
 * fetch them. Endpoints under a scope exclusion show as "Excluded, untested":
 * recorded, never tested.
 */
export function WebSurfaceView() {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.AssetsRead)
  const workflowsOn = useModuleEnabled('scan_workflows')
  const canOpenWorkflows = useHasPermission(Permission.ScanWorkflowsRead) && workflowsOn
  const [tabParam, setTabParam] = useUrlFilter('tab', 'origins')
  const tab: WebSurfaceTab = isWebSurfaceTab(tabParam) ? tabParam : 'origins'

  const [q, setQ] = useUrlFilter('q', '')
  const searchTerm = useSearchQuery(q).term
  const [origin, setOrigin] = useUrlFilter('origin', '')
  const [pathHash, setPathHash] = useUrlFilter('path_hash', '')
  // The path the hash stands for: it only names the chip (the hash filters).
  const [pathLabel, setPathLabel] = useUrlFilter('path', '')
  const [originLabel, setOriginLabel] = useUrlFilter('site', '')
  const [method, setMethod] = useUrlFilter('method', '')
  const [kind, setKind] = useUrlFilter('kind', '')
  const [excluded, setExcluded] = useUrlFilter('excluded', 'false')
  const [sensitive, setSensitive] = useUrlFilter('sensitive', 'false')
  const [eventKind, setEventKind] = useUrlFilter('event', '')
  const [selected, setSelected] = useState<string | null>(null)

  const paging = usePaging('')

  const filters: EndpointFilters = useMemo(
    () => ({
      q: searchTerm,
      originAssetId: origin || undefined,
      pathHash: pathHash || undefined,
      method: method || undefined,
      kind: kind || undefined,
      excludedOnly: excluded === 'true',
      sensitiveOnly: sensitive === 'true',
    }),
    [searchTerm, origin, pathHash, method, kind, excluded, sensitive]
  )

  const stats = useWebEndpointStats(filters, canRead)
  const { data: catalog } = useWebPathCatalog(canRead)
  const catalogByKey = useMemo(() => {
    const m = new Map<string, WebPathCatalogEntry>()
    for (const e of catalog?.entries ?? []) if (e.key) m.set(e.key, e)
    return m
  }, [catalog])

  const origins = useWebOrigins(filters, paging.page, canRead && tab === 'origins')
  const endpoints = useWebEndpoints(filters, paging.page, canRead && tab === 'endpoints')
  const patterns = useWebPathPatterns(filters, paging.page, canRead && tab === 'patterns')
  const events = useWebEndpointEvents(
    {
      kind: eventKind || undefined,
      originAssetId: origin || undefined,
      sensitiveOnly: sensitive === 'true',
    },
    paging.page,
    canRead && tab === 'changes'
  )

  const go = useCallback(
    (
      next: WebSurfaceTab,
      extra?: { origin?: string; originLabel?: string; pathHash?: string; pathLabel?: string }
    ) => {
      setTabParam(next)
      if (extra?.origin !== undefined) {
        setOrigin(extra.origin)
        setOriginLabel(extra.originLabel ?? '')
      }
      if (extra?.pathHash !== undefined) {
        setPathHash(extra.pathHash)
        setPathLabel(extra.pathLabel ?? '')
      }
      paging.reset()
    },
    [setTabParam, setOrigin, setOriginLabel, setPathHash, setPathLabel, paging]
  )

  const s = stats.data
  const metrics: MetricStripItem[] = [
    {
      key: 'endpoints',
      label: t('attackSurface.originWeb.metric.endpoints', 'Endpoints'),
      value: num(s?.total),
      onClick: () => go('endpoints'),
    },
    {
      key: 'unauth_sensitive',
      label: t('attackSurface.originWeb.metric.unauth', 'Sensitive, no auth'),
      value: num(s?.unauth_sensitive),
      tone: 'danger',
      hint: t(
        'attackSurface.web.metric.unauthHint',
        'Sensitive paths answering without authentication'
      ),
      onClick: () => {
        setSensitive('true')
        go('endpoints')
      },
    },
    {
      key: 'excluded_untested',
      label: t('attackSurface.originWeb.metric.untested', 'Excluded, untested'),
      value: num(s?.excluded_untested),
      tone: 'warning',
      hint: t('attackSurface.web.metric.untestedHint', 'Under a scope exclusion: never tested'),
      active: excluded === 'true',
      onClick: () => {
        setExcluded(excluded === 'true' ? 'false' : 'true')
        go('endpoints')
      },
    },
    {
      key: 'excluded_sensitive',
      label: t('attackSurface.web.metric.sensitiveUntested', 'Sensitive and untested'),
      value: num(s?.excluded_sensitive),
      tone: 'danger',
      hint: t(
        'attackSurface.web.metric.sensitiveUntestedHint',
        'Sensitive paths behind an exclusion'
      ),
      onClick: () => {
        setSensitive('true')
        setExcluded('true')
        go('endpoints')
      },
    },
  ]

  const originColumns = useMemo<ColumnDef<WebOriginResponse>[]>(
    () => [
      {
        id: 'origin',
        header: t('attackSurface.web.col.origin', 'Origin'),
        enableSorting: false,
        cell: ({ row }) => (
          <StackedCell
            truncate
            className="max-w-[340px]"
            primary={
              <Link href={`/assets/${row.original.origin_asset_id}`} className="hover:underline">
                {row.original.origin}
              </Link>
            }
            secondary={t('attackSurface.web.col.activeOf', '{active} active of {total}', {
              active: num(row.original.active_count),
              total: num(row.original.endpoint_count),
            })}
          />
        ),
      },
      {
        id: 'new',
        header: t('attackSurface.web.col.new7', 'New (7 days)'),
        enableSorting: false,
        cell: ({ row }) => (
          <span className="tabular-nums">{num(row.original.new_last_7_days)}</span>
        ),
      },
      {
        id: 'unauth',
        header: t('attackSurface.originWeb.metric.unauth', 'Sensitive, no auth'),
        enableSorting: false,
        cell: ({ row }) =>
          num(row.original.unauth_sensitive) > 0 ? (
            <Badge variant="destructive" className="tabular-nums">
              {row.original.unauth_sensitive}
            </Badge>
          ) : (
            <span className="text-muted-foreground">0</span>
          ),
      },
      {
        id: 'gap',
        header: t('attackSurface.web.col.gap', 'Coverage gap'),
        enableSorting: false,
        cell: ({ row }) => {
          const o = row.original
          if (num(o.excluded_untested) === 0)
            return (
              <span className="text-muted-foreground">
                {t('attackSurface.web.col.none', 'None')}
              </span>
            )
          return (
            <span className="text-sm">
              {t('attackSurface.web.col.gapUntested', '{count} untested', {
                count: o.excluded_untested ?? 0,
              })}
              {num(o.excluded_sensitive) > 0 && (
                <span className="text-warning">
                  {` ${t('attackSurface.web.col.gapSensitive', '({count} sensitive)', {
                    count: o.excluded_sensitive ?? 0,
                  })}`}
                </span>
              )}
            </span>
          )
        },
      },
      {
        id: 'last_seen',
        header: t('attackSurface.web.col.lastSeen', 'Last seen'),
        enableSorting: false,
        cell: ({ row }) => <RelativeTime date={row.original.last_seen_at} past />,
      },
      {
        id: 'open',
        header: '',
        enableSorting: false,
        cell: ({ row }) => (
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              go('endpoints', {
                origin: row.original.origin_asset_id ?? '',
                originLabel: row.original.origin ?? '',
              })
            }
          >
            {t('attackSurface.web.view.endpoints', 'Endpoints')}
          </Button>
        ),
      },
    ],
    [go, t]
  )

  const endpointColumns = useEndpointColumns()

  const patternColumns = useMemo<ColumnDef<WebPathPatternResponse>[]>(
    () => [
      {
        id: 'pattern',
        header: t('attackSurface.originWeb.csv.path', 'Path'),
        enableSorting: false,
        cell: ({ row }) => (
          <StackedCell
            truncate
            className="max-w-[420px]"
            primary={<PathText path={row.original.path_template} />}
            secondary={(row.original.methods ?? []).join(', ')}
          />
        ),
      },
      {
        id: 'origins',
        header: t('attackSurface.web.col.origins', 'Origins'),
        enableSorting: false,
        cell: ({ row }) => <span className="tabular-nums">{num(row.original.origin_count)}</span>,
      },
      {
        id: 'reachable',
        header: t('attackSurface.web.col.reachable', 'Answers 2xx'),
        enableSorting: false,
        cell: ({ row }) => (
          <span className="tabular-nums">{num(row.original.reachable_count)}</span>
        ),
      },
      {
        id: 'unauth',
        header: t('attackSurface.web.auth.none', 'No auth'),
        enableSorting: false,
        cell: ({ row }) => <span className="tabular-nums">{num(row.original.unauth_count)}</span>,
      },
      {
        id: 'untested',
        header: t('attackSurface.web.col.untested', 'Untested'),
        enableSorting: false,
        cell: ({ row }) => (
          <span className="tabular-nums">{num(row.original.excluded_untested)}</span>
        ),
      },
      {
        id: 'catalog',
        header: t('attackSurface.web.col.sensitive', 'Sensitive'),
        enableSorting: false,
        cell: ({ row }) => <CatalogBadge entry={row.original.catalog} />,
      },
      {
        id: 'open',
        header: '',
        enableSorting: false,
        cell: ({ row }) => (
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              go('endpoints', {
                pathHash: row.original.path_hash ?? '',
                pathLabel: row.original.path_template ?? '',
                origin: '',
              })
            }
          >
            {t('attackSurface.web.col.where', 'Where')}
          </Button>
        ),
      },
    ],
    [go, t]
  )

  const eventColumns = useEventColumns(catalogByKey)

  if (!canRead) {
    return (
      <Main>
        <PageStack>
          <PageHeader
            title={t('attackSurface.title', 'Attack surface')}
            description={t(
              'attackSurface.web.shortDescription',
              'Origins, endpoints and parameters.'
            )}
          />
          <EmptyState
            icon={ShieldX}
            title={t('attackSurface.web.denied.title', 'Access denied')}
            description={t(
              'attackSurface.web.denied.description',
              "You don't have permission to view assets. Ask your administrator for access."
            )}
          />
        </PageStack>
      </Main>
    )
  }

  const active =
    tab === 'origins'
      ? origins
      : tab === 'endpoints'
        ? endpoints
        : tab === 'patterns'
          ? patterns
          : events

  // Which rows the list shows (origins, endpoints, path patterns, changes):
  // a token first in the toolbar, not a second row under the tabs
  // (research/249 R21). Always one of them, so it cannot be cleared.
  const viewSelect = (
    <FilterSelect<WebSurfaceTab>
      label={t('attackSurface.web.view.label', 'Show')}
      value={tab}
      clearable={false}
      options={(Object.keys(TAB_LABEL) as WebSurfaceTab[]).map((k) => ({
        value: k,
        label: t(`attackSurface.web.view.${k}`, TAB_LABEL[k]),
      }))}
      onChange={(k) => go((k || 'origins') as WebSurfaceTab)}
    />
  )
  const loadingRows = active.isLoading && active.rows.length === 0
  const errorState =
    active.error && !active.isLoading ? (
      <ErrorState
        title={t('attackSurface.originWeb.errorTitle', 'web surface')}
        error={active.error}
        onRetry={() => active.mutate()}
      />
    ) : undefined

  const search =
    tab !== 'changes'
      ? {
          value: q,
          onChange: (v: string) => {
            setQ(v)
            paging.reset()
          },
          placeholder: t('attackSurface.web.search.placeholder', 'Search paths…'),
        }
      : undefined

  const figures = (
    <MetricStrip
      loading={stats.isLoading && !s}
      error={stats.error && !s ? stats.error : undefined}
      items={metrics}
      listFirst
    />
  )

  // Each token is a child of the toolbar's start, so a phone can hold the
  // ones that do not filter in the Filters sheet one by one.
  const toolbarStart = (
    <>
      {viewSelect}
      {tab === 'endpoints' && (
        <>
          <FilterSelect
            label={t('attackSurface.originWeb.csv.method', 'Method')}
            value={method}
            allLabel={t('attackSurface.web.filter.anyMethod', 'Any method')}
            options={METHODS.map((m) => ({ value: m, label: m }))}
            onChange={setMethod}
          />
          <FilterSelect
            label={t('attackSurface.originWeb.csv.kind', 'Kind')}
            value={kind}
            allLabel={t('attackSurface.web.filter.anyKind', 'Any kind')}
            options={KINDS.map((k) => ({
              value: k,
              label: k.charAt(0).toUpperCase() + k.slice(1),
            }))}
            onChange={setKind}
          />
        </>
      )}
      {tab === 'changes' && (
        <FilterSelect
          label={t('attackSurface.originWeb.changes.kind', 'Change')}
          value={eventKind}
          allLabel={t('attackSurface.web.filter.anyChange', 'Any change')}
          options={Object.entries(EVENT_KINDS).map(([k, label]) => ({
            value: k,
            label: t(`attackSurface.web.event.${k}`, label),
          }))}
          onChange={setEventKind}
        />
      )}
      <FilterToggle
        label={t('attackSurface.web.filter.sensitiveOnly', 'Sensitive only')}
        pressed={sensitive === 'true'}
        onPressedChange={(c) => {
          setSensitive(c ? 'true' : 'false')
          paging.reset()
        }}
      />
      {pathHash && (
        <RemovableFilterChip
          text={
            pathLabel
              ? t('attackSurface.web.filter.pathChip', 'Path: {path}', { path: pathLabel })
              : t('attackSurface.web.filter.samePath', 'Same path')
          }
          onRemove={() => {
            setPathHash('')
            setPathLabel('')
            paging.reset()
          }}
          removeLabel={t('attackSurface.web.filter.clearPath', 'Clear path filter')}
          data-testid="web-chip-path"
        />
      )}
      {origin && (
        <RemovableFilterChip
          text={
            originLabel
              ? t('attackSurface.web.filter.siteChip', 'Site: {site}', { site: originLabel })
              : t('attackSurface.web.filter.oneOrigin', 'One site')
          }
          onRemove={() => {
            setOrigin('')
            setOriginLabel('')
            paging.reset()
          }}
          removeLabel={t('attackSurface.web.filter.clearOrigin', 'Clear origin filter')}
          data-testid="web-chip-origin"
        />
      )}
    </>
  )

  return (
    <Main>
      <PageStack>
        <PageHeader title={t('attackSurface.title', 'Attack surface')} />
        <AttackSurfaceSectionTabs />
        <PageLead
          title={
            tab === 'origins'
              ? t('attackSurface.lead.webSites', 'Web sites')
              : t(`attackSurface.web.view.${tab}`, TAB_LABEL[tab])
          }
          count={
            <ListCount
              failed={!!active.error && 'said-below'}
              total={active.total}
              loading={loadingRows}
            />
          }
          help={t(
            'attackSurface.web.description',
            'What your web origins serve: endpoints, their parameters (names only), the same path across origins, and what changed.'
          )}
        />
        <div>
          {tab === 'origins' ? (
            <DataTable
              columns={originColumns}
              data={origins.rows}
              getRowId={(o) => o.origin_asset_id ?? o.origin ?? ''}
              showSearch={false}
              search={search}
              showColumnToggle={false}
              toolbarStart={toolbarStart}
              figures={figures}
              isLoading={loadingRows}
              errorState={errorState}
              manualPagination
              rowCount={origins.total}
              pagination={paging.pagination}
              onPaginationChange={paging.setPagination}
              pageSizeOptions={PAGE_SIZES}
              emptyState={{
                nothingYet: (
                  <EmptyState
                    card={false}
                    icon={Globe}
                    title={t('attackSurface.web.empty.origins', 'No web origins yet')}
                    description={t(
                      'attackSurface.web.empty.originsHint',
                      'Crawl a web service (a workflow with a web crawl step) to record what it serves.'
                    )}
                    // The hint names a workflow: the way to one, for who may see them.
                    action={
                      canOpenWorkflows ? (
                        <Button asChild variant="outline" size="sm">
                          <Link href="/scans/workflows">
                            {t('attackSurface.web.empty.openWorkflows', 'Open scan workflows')}
                          </Link>
                        </Button>
                      ) : undefined
                    }
                  />
                ),
              }}
            />
          ) : tab === 'endpoints' ? (
            <DataTable
              columns={endpointColumns}
              data={endpoints.rows}
              getRowId={(e) => e.id ?? ''}
              onRowClick={(e) => setSelected(e.id ?? null)}
              showSearch={false}
              search={search}
              showColumnToggle={false}
              toolbarStart={toolbarStart}
              figures={figures}
              isLoading={loadingRows}
              errorState={errorState}
              manualPagination
              rowCount={endpoints.total}
              pagination={paging.pagination}
              onPaginationChange={paging.setPagination}
              pageSizeOptions={PAGE_SIZES}
              emptyMessage={t('attackSurface.web.empty.endpoints', 'No endpoints match')}
              emptyDescription={t(
                'attackSurface.web.empty.endpointsHint',
                'Clear a filter, or crawl the origin again.'
              )}
            />
          ) : tab === 'patterns' ? (
            <DataTable
              columns={patternColumns}
              data={patterns.rows}
              getRowId={(p) => p.path_hash ?? ''}
              showSearch={false}
              search={search}
              showColumnToggle={false}
              toolbarStart={toolbarStart}
              figures={figures}
              isLoading={loadingRows}
              errorState={errorState}
              manualPagination
              rowCount={patterns.total}
              pagination={paging.pagination}
              onPaginationChange={paging.setPagination}
              pageSizeOptions={PAGE_SIZES}
              emptyMessage={t('attackSurface.web.empty.patterns', 'No path patterns')}
              emptyDescription={t(
                'attackSurface.web.empty.patternsHint',
                'Paths appear here once an origin is crawled; the same path on many origins is listed once.'
              )}
            />
          ) : (
            <DataTable
              columns={eventColumns}
              data={events.rows}
              getRowId={(e) => e.id ?? ''}
              onRowClick={(e) => setSelected(e.endpoint_id ?? null)}
              showSearch={false}
              search={search}
              showColumnToggle={false}
              toolbarStart={toolbarStart}
              figures={figures}
              isLoading={loadingRows}
              errorState={errorState}
              manualPagination
              rowCount={events.total}
              pagination={paging.pagination}
              onPaginationChange={paging.setPagination}
              pageSizeOptions={PAGE_SIZES}
              emptyMessage={t('attackSurface.web.noChanges', 'No changes')}
              emptyDescription={t(
                'attackSurface.web.noChangesHint',
                'New, gone and changed endpoints appear here after each crawl.'
              )}
            />
          )}
        </div>
        <EndpointSheet
          endpointId={selected}
          onClose={() => setSelected(null)}
          onChanged={() => void endpoints.mutate()}
        />
        <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <Globe className="h-3.5 w-3.5" aria-hidden />
          {t(
            'attackSurface.web.pathsAsText',
            'Paths are shown as text and never opened from here.'
          )}
        </p>
      </PageStack>
    </Main>
  )
}
