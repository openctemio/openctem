'use client'

/**
 * The selected node of an origin's path tree, beside the tree (desktop) or
 * under the level's list (phone): what the heading says is always the node
 * the tree has selected.
 *
 * - Its full address, with Copy.
 * - One line of counts: the endpoints under it after the filters, the open
 *   findings there, and what the filters hide (with Show all).
 * - The endpoints under it (desktop: a table sorted on the server, a row
 *   opens the endpoint sheet). A site a scanner hit but no crawl recorded
 *   has none: the pane says so in a sentence, with Crawl, never an empty
 *   table.
 * - The open findings under it, the same ones the tree's count holds.
 * - When the filters hide everything here, which filters, with Clear filters
 *   and Show all paths.
 */

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { ChipList } from '@/features/assets/components/service-cells'
import { useMemo, type ReactNode } from 'react'
import type { ColumnDef, SortingState } from '@tanstack/react-table'
import { Bug, ExternalLink, EyeOff, File, Folder, Globe, Radar, Route } from 'lucide-react'
import { SafeExternalLink } from '@/components/safe-external-link'
import { safeHref } from '@/lib/safe-href'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { CopyValueButton } from '@/features/assets/components/property-value'
import { DataTable, EmptyState, ErrorState, RelativeTime, StackedCell } from '@/features/shared'
import type { WebPathEndpoint, WebPathLevel } from '../api/use-web-paths'
import { activePathFilters, nodeAddress, pathUnder, type PathFilters } from '../lib/web-paths-url'
import { PathFindingsList } from './path-findings-list'
import { FindingsCount } from './path-tree'
import { pathFilterText } from './paths-filters'
import { ExcludedBadge, MethodBadge } from './web-surface-badges'

const PAGE_SIZES = [20, 50, 100]

/** Table column id -> the API's sort key. */
const SORT_KEY: Record<string, string> = {
  endpoint: 'path',
  status: 'status',
  content_type: 'content_type',
  findings: 'findings',
  first_seen: 'first_seen',
  last_seen: 'last_seen',
}

/** SortingState <-> the API's sort parameter ("-" first: descending). */
export function sortParam(s: SortingState): string | undefined {
  const first = s[0]
  const key = first ? SORT_KEY[first.id] : undefined
  if (!key) return undefined
  return first.desc ? `-${key}` : key
}

function usePathColumns(node: string): ColumnDef<WebPathEndpoint>[] {
  const { t } = useTranslation()
  return useMemo<ColumnDef<WebPathEndpoint>[]>(
    () => [
      {
        id: 'endpoint',
        header: t('attackSurface.web.col.endpoint', 'Endpoint'),
        meta: {
          kind: 'name',
          label: t('attackSurface.web.col.endpoint', 'Endpoint'),
          pin: 'start',
        },
        cell: ({ row }) => (
          <div className="flex min-w-0 items-start gap-2">
            <MethodBadge method={row.original.method} />
            {/* The path shows whole where the column has room; where it has not, it
                ends in an ellipsis and the full path is the hover title. */}
            <StackedCell
              className="flex-1"
              primary={
                <span
                  className="block truncate font-mono text-sm"
                  title={row.original.path_template}
                >
                  {pathUnder(row.original.path_template ?? '/', node)}
                </span>
              }
              secondary={
                !row.original.in_scope ? (
                  <ExcludedBadge exclusionId={row.original.exclusion_id} />
                ) : undefined
              }
            />
          </div>
        ),
      },
      {
        id: 'status',
        header: t('attackSurface.paths.col.status', 'Last status'),
        // Columns drop by the table's width, least important first, so none is
        // ever cut at the table's edge.
        meta: {
          kind: 'number',
          label: t('attackSurface.paths.col.status', 'Last status'),
          dropOrder: 5,
        },
        cell: ({ row }) => <span className="tabular-nums">{row.original.last_status || '-'}</span>,
      },
      {
        id: 'findings',
        header: t('attackSurface.paths.col.findings', 'Findings'),
        meta: { kind: 'number', label: t('attackSurface.paths.col.findings', 'Findings') },
        cell: ({ row }) =>
          row.original.finding_count > 0 ? (
            <FindingsCount
              count={row.original.finding_count}
              severity={row.original.top_severity}
            />
          ) : (
            <EmptyCell />
          ),
      },
      {
        id: 'content_type',
        header: t('attackSurface.paths.col.contentType', 'Content type'),
        meta: {
          kind: 'text',
          label: t('attackSurface.paths.col.contentType', 'Content type'),
          dropOrder: 3,
        },
        cell: ({ row }) => (
          <span className="block truncate text-sm text-muted-foreground">
            {row.original.content_type || '-'}
          </span>
        ),
      },
      {
        id: 'technologies',
        header: t('attackSurface.paths.col.technologies', 'Technologies'),
        enableSorting: false,
        meta: {
          kind: 'tags',
          label: t('attackSurface.paths.col.technologies', 'Technologies'),
          dropOrder: 2,
        },
        cell: ({ row }) => {
          const tech = row.original.technologies ?? []
          if (tech.length === 0) return <EmptyCell />
          return (
            <ChipList
              label={t('attackSurface.paths.technologiesLabel', 'technologies')}
              items={tech.map((name) => ({
                key: name,
                text: name,
                node: (
                  <Badge variant="secondary" className="max-w-40 truncate" title={name}>
                    {name}
                  </Badge>
                ),
              }))}
            />
          )
        },
      },
      {
        id: 'first_seen',
        header: t('attackSurface.paths.col.firstSeen', 'First seen'),
        meta: {
          kind: 'datetime-recent',
          label: t('attackSurface.paths.col.firstSeen', 'First seen'),
          dropOrder: 1,
        },
        cell: ({ row }) => (
          <RelativeTime date={row.original.first_seen_at} past className="block truncate" />
        ),
      },
      {
        id: 'last_seen',
        header: t('attackSurface.web.col.lastSeen', 'Last seen'),
        meta: {
          kind: 'datetime-recent',
          label: t('attackSurface.web.col.lastSeen', 'Last seen'),
          dropOrder: 4,
        },
        cell: ({ row }) => (
          <RelativeTime date={row.original.last_seen_at} past className="block truncate" />
        ),
      },
    ],
    [t, node]
  )
}

export interface PathNodePaneProps {
  /** The origin ("https://shop.example.com"). */
  origin: string
  path: string
  /** The node is a leaf (no child path): a file or an endpoint. */
  leaf: boolean
  filters: PathFilters
  level: {
    data?: WebPathLevel
    error?: unknown
    isLoading: boolean
    mutate: () => unknown
  }
  /** Desktop: the endpoints as a table; phone: the caller lists them. */
  table: boolean
  pagination: { pageIndex: number; pageSize: number }
  onPaginationChange: (p: { pageIndex: number; pageSize: number }) => void
  sorting: SortingState
  onSortingChange: (s: SortingState) => void
  onEndpoint: (id: string) => void
  onClearFilters: () => void
  onShowAllPaths: () => void
  canCrawl: boolean
  onCrawl: () => void
  /**
   * Which findings the level lists: every one under the node (desktop), or
   * those at its own path (a phone, whose list drills into the children).
   */
  findingsScope?: 'under' | 'here'
  /** At the root: open findings of the site with no path on it (a TLS or port finding). */
  originFindings?: number
  /** At the root: the site as a whole (counts, security headers), under the header. */
  siteSummary?: ReactNode
  /** At the root: what a sensor saw when it fetched the site, at the end. */
  siteEvidence?: ReactNode
  /** Drawn under the header (a phone's list of the level). */
  children?: ReactNode
}

export function PathNodePane({
  origin,
  path,
  leaf,
  filters,
  level,
  table,
  pagination,
  onPaginationChange,
  sorting,
  onSortingChange,
  onEndpoint,
  onClearFilters,
  onShowAllPaths,
  canCrawl,
  onCrawl,
  findingsScope = 'under',
  originFindings = 0,
  siteSummary,
  siteEvidence,
  children,
}: PathNodePaneProps) {
  const { t } = useTranslation()
  const columns = usePathColumns(path)
  const data = level.data
  const address = nodeAddress(origin, path)
  const endpoints = data?.totals.endpoints ?? 0
  const findings = data?.totals.findings ?? 0
  const hidden = data?.totals.hidden ?? 0
  const active = activePathFilters(filters)
  const Icon = path === '/' ? Globe : leaf ? File : Folder

  const header = (
    <div className="flex min-w-0 flex-col gap-1" data-slot="path-node-header">
      <div className="flex min-w-0 items-center gap-2">
        <Icon aria-hidden className="size-4 shrink-0 text-muted-foreground" />
        <h3
          className="min-w-0 break-all font-mono text-sm font-medium"
          data-testid="path-node-address"
        >
          {address}
        </h3>
        <CopyValueButton text={address} />
        {safeHref(address, { allowRelative: false }) && (
          <SafeExternalLink
            href={address}
            urlOptions={{ allowRelative: false }}
            aria-label={t('attackSurface.web.sheet.openUrl', 'Open in a new tab')}
            title={t('attackSurface.web.sheet.openUrl', 'Open in a new tab')}
            className="inline-flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
          >
            <ExternalLink className="size-3" aria-hidden />
          </SafeExternalLink>
        )}
      </div>
      <p
        className="flex min-h-8 flex-wrap items-center gap-x-3 text-sm text-muted-foreground"
        aria-live="polite"
      >
        {data ? (
          <>
            <span>
              {t(
                'attackSurface.paths.nodeEndpoints',
                '{count, plural, one {# endpoint} other {# endpoints}}',
                { count: endpoints }
              )}
            </span>
            <span className="inline-flex items-center gap-1">
              {findings > 0 ? (
                <FindingsCount count={findings} severity={data.totals.top_severity} />
              ) : null}
              {t(
                'attackSurface.paths.nodeFindings',
                '{count, plural, =0 {no open findings} one {open finding} other {open findings}}',
                { count: findings }
              )}
            </span>
            {path === '/' && originFindings > 0 && (
              <span>
                {t(
                  'attackSurface.paths.originFindings',
                  '{count, plural, one {# finding on the site as a whole} other {# findings on the site as a whole}}',
                  { count: originFindings }
                )}
              </span>
            )}
            {hidden > 0 && (
              <span className="inline-flex items-center gap-1">
                {t('attackSurface.paths.hiddenHere', '{count} hidden by filters', {
                  count: hidden,
                })}
                <Button variant="link" onClick={onClearFilters}>
                  {t('attackSurface.paths.showAll', 'Show all')}
                </Button>
              </span>
            )}
          </>
        ) : (
          <Skeleton className="h-3 w-48" />
        )}
      </p>
    </div>
  )

  if (level.error && !data) {
    return (
      <div className="flex min-w-0 flex-col gap-3">
        {header}
        <ErrorState
          title={t('attackSurface.paths.title', 'Paths')}
          error={level.error}
          onRetry={() => void level.mutate()}
        />
      </div>
    )
  }

  // Nothing here at all: say why, and the one step that shows something.
  if (data && endpoints === 0 && findings === 0) {
    // Endpoint filters hide endpoints (counted as hidden); the search also
    // hides findings at paths no endpoint records.
    const filtered = hidden > 0 || filters.q !== ''
    return (
      <div className="flex min-w-0 flex-col gap-3">
        {header}
        <EmptyState
          icon={filtered ? EyeOff : Route}
          title={
            filtered
              ? t('attackSurface.paths.filteredOut', 'The filters hide everything here')
              : t('attackSurface.paths.nothingRecorded', 'Nothing recorded under this path')
          }
          description={
            filtered
              ? t('attackSurface.paths.filteredBy', 'Filters in force: {filters}.', {
                  filters: active.map((k) => pathFilterText(t, k, filters)).join(', '),
                })
              : undefined
          }
          action={
            <div className="flex flex-wrap justify-center gap-2">
              {filtered && (
                <Button onClick={onClearFilters}>
                  {t('attackSurface.paths.clearFilters', 'Clear filters')}
                </Button>
              )}
              {path !== '/' && (
                <Button variant="outline" onClick={onShowAllPaths}>
                  {t('attackSurface.paths.showAllPaths', 'Show all paths')}
                </Button>
              )}
            </div>
          }
        />
      </div>
    )
  }

  const nodeFindings = data?.node_findings ?? []
  const findingsTitle =
    findingsScope === 'here'
      ? t('attackSurface.paths.findingsHere', 'Open findings at this path')
      : t('attackSurface.paths.findingsUnder', 'Open findings under this path')
  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="path-node-pane">
      {header}
      {path === '/' && siteSummary}
      {children}
      {table && (endpoints > 0 || !data) && (
        <DataTable
          columns={columns}
          data={data?.endpoints ?? []}
          getRowId={(e) => e.id ?? `${e.method} ${e.path_template}`}
          onRowClick={(e) => e.id && onEndpoint(e.id)}
          showToolbar={false}
          showSearch={false}
          showColumnToggle={false}
          caption={t('attackSurface.paths.tableCaption', 'Endpoints under {path}', { path })}
          isLoading={level.isLoading && !data}
          manualPagination
          rowCount={data?.endpoint_total ?? 0}
          pagination={pagination}
          onPaginationChange={onPaginationChange}
          pageSizeOptions={PAGE_SIZES}
          sorting={sorting}
          onSortingChange={onSortingChange}
        />
      )}
      {data && endpoints === 0 && findings > 0 && (
        // Scanned, never crawled (or a path the crawl never listed): the
        // findings are at paths a scanner requested. No empty table.
        <div
          className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-md border bg-muted/40 px-3 py-2 text-sm text-muted-foreground"
          data-testid="path-node-uncrawled"
        >
          <span className="min-w-0 flex-1">
            {t(
              'attackSurface.paths.uncrawledHere',
              'No crawl has recorded an endpoint here. The findings below are at paths a scanner requested.'
            )}
          </span>
          {canCrawl && (
            <Button variant="outline" onClick={onCrawl}>
              <Radar aria-hidden />
              {t('attackSurface.paths.crawl', 'Crawl this site')}
            </Button>
          )}
        </div>
      )}
      {nodeFindings.length > 0 && (
        <section className="flex min-w-0 flex-col gap-2" aria-labelledby="path-node-findings">
          <h4 id="path-node-findings" className="flex items-center gap-2 text-sm font-medium">
            <Bug aria-hidden className="size-4 text-muted-foreground" />
            {findingsTitle}
          </h4>
          <PathFindingsList
            findings={nodeFindings}
            total={data?.node_finding_total ?? nodeFindings.length}
            label={findingsTitle}
          />
        </section>
      )}
      {path === '/' && siteEvidence}
    </div>
  )
}
