'use client'

/**
 * The Web tab of an origin asset: its endpoints and findings as a tree of
 * path segments (server/docs/architecture/web-surface.md, "Path tree"), the
 * site summary at the root, and the site's parameters and changes as
 * overlays from the toolbar.
 *
 * - From 1024 px: two panes. The tree on the start side (the host whole
 *   above it, its width dragged by the viewer and remembered), the detail
 *   beside it: the selected node (PathNodePane: its address, its endpoints,
 *   its findings), or one endpoint (EndpointDetail) in its place when a row
 *   is picked or the node is a leaf with one endpoint. Never a third panel,
 *   never a sheet over the pane.
 * - Below 1024 px: one level at a time, as a list with a breadcrumb; a path
 *   drills in, an endpoint opens the sheet, the findings at the path follow.
 *
 * Filters sit behind one Filters button and every filter in force is a named
 * chip under the toolbar, the default (static files hidden) included. They
 * apply to the tree, the counts, the lists and Export alike. A path under a
 * scope exclusion stays listed and marked, never hidden. Every value is scan
 * output and renders as text; parameter values are never stored, so none can
 * show.
 */

import { useCallback, useMemo, useState, type ReactNode } from 'react'
import type { SortingState } from '@tanstack/react-table'
import {
  Braces,
  ChevronRight,
  Download,
  File,
  Folder,
  History,
  ListTree,
  Radar,
  Route,
} from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import {
  DrillDownBreadcrumb,
  EmptyState,
  ErrorState,
  ListToolbar,
  ToolbarAction,
} from '@/features/shared'
import { ResizableSplit } from '@/features/shared/components/resizable-split'
import { DetailHeader, DetailSheet } from '@/features/shared/components/detail-sheet-layout'
import { useIsMobile, useIsTablet } from '@/hooks/use-mobile'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useUrlFilter } from '@/hooks/use-url-param'
import { LazyScanAssetsDialog } from '@/features/scans/components/lazy-dialogs'
import { useWebPaths, type WebPathEndpoint, type WebPathFolder } from '../api/use-web-paths'
import { downloadCsv, fetchPathEndpoints, pathEndpointsCsv } from '../lib/web-csv'
import {
  DEFAULT_PATH_FILTERS,
  NO_PATH_FILTERS,
  normalizeNodePath,
  pathTrail,
  type PathFilters,
} from '../lib/web-paths-url'
import { EndpointDetail } from './endpoint-detail'
import { EndpointSheet } from './endpoint-sheet'
import { OriginChangesTable, OriginParametersTable, OriginSiteSummary } from './origin-web-section'
import { PathNodePane, sortParam } from './path-node-pane'
import { FindingsCount, NodeCounts, PathTree, PathTreeColumns, PathTreeHost } from './path-tree'
import { PathsFilterButton, PathsFilterChips } from './paths-filters'
import { ExcludedBadge, MethodBadge, PathText } from './web-surface-badges'

export interface OriginPathsTabProps {
  assetId: string
  /** The origin (asset name): the root row's label and the crawl target. */
  assetName: string
  /** The viewer may start a scan of this asset now (the page's scan gate). */
  canCrawl: boolean
  /** The asset's properties (`asset.metadata`), read for the security headers. */
  properties?: unknown
  /** What a sensor saw when it fetched the site, shown at the root. */
  siteEvidence?: ReactNode
}

/** The site's parameters or changes, each a table in an overlay. */
type SiteList = 'parameters' | 'changes' | null

/** The phone and tablet form: one level as a list, a breadcrumb back up. */
function PathDrillList({
  assetName,
  path,
  folders,
  endpoints,
  loading,
  onPath,
  onEndpoint,
}: {
  assetName: string
  path: string
  folders: WebPathFolder[]
  endpoints: WebPathEndpoint[]
  loading: boolean
  onPath: (p: string) => void
  onEndpoint: (id: string) => void
}) {
  const { t } = useTranslation()
  const trail = pathTrail(path)
  if (!loading && folders.length === 0 && endpoints.length === 0 && path === '/') return null
  return (
    <div className="flex min-w-0 flex-col gap-2" data-testid="path-drill">
      {path !== '/' && (
        <DrillDownBreadcrumb
          mono
          steps={[
            { label: assetName.replace(/^https?:\/\//i, ''), onSelect: () => onPath('/') },
            ...trail.slice(0, -1).map((n) => ({ label: n.name, onSelect: () => onPath(n.path) })),
          ]}
          value={trail[trail.length - 1]?.name ?? ''}
        />
      )}
      {(loading || folders.length > 0 || endpoints.length > 0) && (
        <ul
          className="divide-y rounded-lg border bg-card"
          aria-label={t('attackSurface.paths.levelLabel', 'Paths at this level')}
          aria-busy={loading}
        >
          {loading && folders.length === 0 && endpoints.length === 0
            ? [0, 1, 2].map((i) => (
                <li key={i} className="flex h-11 items-center px-3">
                  <Skeleton className="h-3 w-40" />
                </li>
              ))
            : null}
          {endpoints.map((e) => (
            <li key={e.id}>
              <button
                type="button"
                onClick={() => e.id && onEndpoint(e.id)}
                className="flex min-h-11 w-full items-center gap-2 px-3 py-2 text-start hover:bg-muted"
              >
                <MethodBadge method={e.method} />
                <span className="min-w-0 flex-1">
                  <PathText path={e.path_template} className="line-clamp-2" />
                  {!e.in_scope && <ExcludedBadge exclusionId={e.exclusion_id} />}
                </span>
                <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
                  {e.last_status || '-'}
                </span>
                <span className="inline-flex min-w-9 shrink-0 items-center justify-end text-xs">
                  <FindingsCount count={e.finding_count} severity={e.top_severity} />
                </span>
              </button>
            </li>
          ))}
          {folders.map((f) => {
            const Icon = f.param ? Braces : f.has_folders ? Folder : File
            return (
              <li key={f.path}>
                <button
                  type="button"
                  onClick={() => onPath(f.path)}
                  className="flex min-h-11 w-full items-center gap-2 px-3 py-2 text-start hover:bg-muted"
                >
                  <Icon
                    aria-hidden
                    className={
                      f.param
                        ? 'size-4 shrink-0 text-primary'
                        : 'size-4 shrink-0 text-muted-foreground'
                    }
                  />
                  <span className="min-w-0 flex-1 truncate font-mono text-sm" title={f.name}>
                    {f.param && (
                      <span className="sr-only">
                        {t('attackSurface.paths.paramNode', 'Variable segment')}{' '}
                      </span>
                    )}
                    {f.name}
                  </span>
                  <NodeCounts
                    endpoints={f.endpoints}
                    findings={f.findings}
                    severity={f.top_severity}
                    outOfScope={f.out_of_scope}
                  />
                  <ChevronRight aria-hidden className="size-4 shrink-0 text-muted-foreground" />
                </button>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

export function OriginPathsTab({
  assetId,
  assetName,
  canCrawl,
  properties,
  siteEvidence,
}: OriginPathsTabProps) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const tablet = useIsTablet()
  const compact = phone || tablet
  const [rawPath, setRawPath] = useUrlFilter('path', '/')
  const path = normalizeNodePath(rawPath)
  const [input, setInput] = useState('')
  const { term } = useSearchQuery(input)
  const [base, setBase] = useState<PathFilters>(DEFAULT_PATH_FILTERS)
  const filters = useMemo(() => ({ ...base, q: term }), [base, term])
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: 50 })
  const [sorting, setSorting] = useState<SortingState>([])
  const sort = sortParam(sorting)
  // The picked endpoint, in the URL so a link opens it: the detail pane on a
  // wide screen, the sheet on a narrow one (never both).
  const [endpointParam, setEndpointParam] = useUrlFilter('endpoint', '')
  const [siteList, setSiteList] = useState<SiteList>(null)
  const [crawlOpen, setCrawlOpen] = useState(false)
  const [exporting, setExporting] = useState(false)

  const resetPage = () => setPagination((s) => ({ ...s, pageIndex: 0 }))
  const goTo = useCallback(
    (p: string) => {
      setRawPath(p)
      setEndpointParam('')
      setPagination((s) => ({ ...s, pageIndex: 0 }))
    },
    [setRawPath, setEndpointParam]
  )
  const openEndpoint = useCallback(
    (id: string) => {
      setSiteList(null)
      setEndpointParam(id)
    },
    [setEndpointParam]
  )
  const onFilters = (f: PathFilters) => {
    setBase({ ...f, q: '' })
    resetPage()
  }
  const clearFilters = () => {
    setBase(NO_PATH_FILTERS)
    setInput('')
    resetPage()
  }

  // The selected node: its endpoints (all below it on desktop, its own on a
  // phone, where its children are the list), its child paths and its findings.
  const level = useWebPaths(assetId, path, filters, {
    here: compact,
    findings: true,
    page: pagination.pageIndex + 1,
    perPage: compact ? 100 : pagination.pageSize,
    sort,
  })
  // The origin as a whole: the root row and the never-crawled state.
  const root = useWebPaths(assetId, '/', filters, { perPage: 0 })
  const data = level.data
  const totals = root.data?.totals
  const origin = data?.endpoints[0]?.origin || assetName
  const host = assetName.replace(/^https?:\/\//i, '')
  // A leaf with one endpoint is that endpoint: the pane shows it at once
  // instead of a one-row table and the same findings again.
  const soleEndpoint =
    !compact &&
    !!data &&
    data.folders.length === 0 &&
    data.endpoint_total === 1 &&
    data.endpoints.length === 1 &&
    path !== '/'
      ? (data.endpoints[0].id ?? null)
      : null
  const shownEndpoint = endpointParam || soleEndpoint

  const exportCsv = async () => {
    setExporting(true)
    try {
      const { rows, total } = await fetchPathEndpoints(assetId, path, filters, sort)
      downloadCsv(
        pathEndpointsCsv(rows, [
          t('attackSurface.originWeb.csv.method', 'Method'),
          t('attackSurface.originWeb.csv.path', 'Path'),
          t('attackSurface.originWeb.csv.status', 'Status'),
          t('attackSurface.paths.csv.contentType', 'Content type'),
          t('attackSurface.paths.csv.findings', 'Open findings'),
          t('attackSurface.originWeb.csv.auth', 'Auth'),
          t('attackSurface.originWeb.csv.params', 'Parameters'),
          t('attackSurface.paths.csv.firstSeen', 'First seen'),
          t('attackSurface.originWeb.csv.lastSeen', 'Last seen'),
        ]),
        'web-paths.csv'
      )
      if (total > rows.length) {
        toast.info(
          t(
            'attackSurface.paths.exportCapped',
            'Exported the first {shown} of {total, plural, one {# endpoint} other {# endpoints}}.',
            {
              shown: rows.length,
              total,
            }
          )
        )
      }
    } catch {
      toast.error(t('attackSurface.originWeb.exportFailed', 'Could not export. Try again.'))
    } finally {
      setExporting(false)
    }
  }

  const crawlDialog = canCrawl ? (
    <LazyScanAssetsDialog
      open={crawlOpen}
      onOpenChange={setCrawlOpen}
      title={t('attackSurface.paths.crawl', 'Crawl this site')}
      preferCapabilities={['crawler', 'crawl', 'crawl.web']}
      candidates={[{ id: assetId, label: assetName, target: assetName.trim() }]}
    />
  ) : null

  if (root.error && !root.data) {
    return (
      <ErrorState
        title={t('attackSurface.paths.title', 'Paths')}
        error={root.error}
        onRetry={() => void root.mutate()}
      />
    )
  }

  // Never crawled and no finding at a path: say so, with the one thing to do.
  if (totals && totals.recorded === 0 && totals.findings === 0 && !filters.q) {
    return (
      <div className="flex min-w-0 flex-col gap-page" data-testid="origin-paths">
        <EmptyState
          icon={Route}
          title={t('attackSurface.paths.emptyTitle', 'This site has not been crawled yet')}
          description={t(
            'attackSurface.paths.emptyHint',
            'Paths appear here after a crawl visits the site and records the pages and API calls it finds. Paths under a scope exclusion are recorded but never requested.'
          )}
          action={
            canCrawl ? (
              <Button onClick={() => setCrawlOpen(true)}>
                <Radar aria-hidden />
                {t('attackSurface.paths.crawl', 'Crawl this site')}
              </Button>
            ) : undefined
          }
        />
        <OriginSiteSummary assetId={assetId} properties={properties} />
        {siteEvidence}
        {crawlDialog}
      </div>
    )
  }

  const pane = (
    <PathNodePane
      origin={origin}
      path={path}
      leaf={!!data && data.folders.length === 0}
      filters={filters}
      level={level}
      table={!compact}
      pagination={pagination}
      onPaginationChange={setPagination}
      sorting={sorting}
      onSortingChange={(s) => {
        setSorting(s)
        resetPage()
      }}
      onEndpoint={openEndpoint}
      onClearFilters={clearFilters}
      onShowAllPaths={() => {
        clearFilters()
        goTo('/')
      }}
      canCrawl={canCrawl}
      onCrawl={() => setCrawlOpen(true)}
      findingsScope={compact ? 'here' : 'under'}
      originFindings={totals?.origin_findings ?? 0}
      siteSummary={
        <OriginSiteSummary
          assetId={assetId}
          properties={properties}
          onUntested={() => onFilters({ ...base, scope: 'out' })}
        />
      }
      siteEvidence={siteEvidence}
    >
      {compact ? (
        <PathDrillList
          assetName={assetName}
          path={path}
          folders={data?.folders ?? []}
          endpoints={data?.endpoints ?? []}
          loading={level.isLoading}
          onPath={goTo}
          onEndpoint={openEndpoint}
        />
      ) : null}
    </PathNodePane>
  )

  const rescan = canCrawl ? () => setCrawlOpen(true) : undefined
  const detail =
    !compact && shownEndpoint ? (
      <EndpointDetail
        key={shownEndpoint}
        endpointId={shownEndpoint}
        variant="pane"
        // A sole endpoint has no list to go back to.
        onBack={endpointParam ? () => setEndpointParam('') : undefined}
        onChanged={() => void level.mutate()}
        onRescan={rescan}
      />
    ) : (
      pane
    )

  return (
    <div className="flex min-w-0 flex-col gap-3" data-testid="origin-paths">
      <ListToolbar
        search={{
          value: input,
          onChange: (v) => {
            setInput(v)
            resetPage()
          },
          placeholder: t('attackSurface.paths.search', 'Search paths…'),
        }}
        filter={<PathsFilterButton filters={base} onFilters={onFilters} />}
        end={
          <>
            <ToolbarAction
              icon={ListTree}
              label={t('attackSurface.originWeb.tab.parameters', 'Parameters')}
              onClick={() => setSiteList('parameters')}
            />
            <ToolbarAction
              icon={History}
              label={t('attackSurface.originWeb.tab.changes', 'Changes')}
              onClick={() => setSiteList('changes')}
            />
            <ToolbarAction
              icon={Download}
              label={t('attackSurface.paths.exportHere', 'Export CSV')}
              onClick={() => void exportCsv()}
              disabled={exporting}
            />
          </>
        }
        below={
          <PathsFilterChips
            filters={filters}
            onRemove={(next, key) => {
              if (key === 'q') setInput('')
              else onFilters(next)
            }}
            onClearAll={clearFilters}
          />
        }
      />
      {compact ? (
        pane
      ) : (
        <ResizableSplit
          storageKey="openctem.paths.treeWidth"
          defaultWidth={352}
          minWidth={256}
          maxFraction={0.5}
          handleLabel={t('attackSurface.paths.resizeTree', 'Resize the path tree')}
          start={
            <nav
              aria-label={t('attackSurface.paths.treeLabel', 'Paths of this site')}
              className="sticky top-[calc(var(--app-header-h,3.5rem)+0.5rem)] max-h-[calc(100dvh-var(--app-header-h,3.5rem)-2rem)] min-h-64 overflow-auto rounded-lg border bg-card"
            >
              <PathTreeHost host={host} />
              <PathTreeColumns />
              <div className="px-1">
                <PathTree
                  assetId={assetId}
                  filters={filters}
                  selected={path}
                  onSelect={goTo}
                  rootLabel="/"
                  rootEndpoints={totals?.endpoints ?? 0}
                  rootFindings={totals?.findings ?? 0}
                  rootSeverity={totals?.top_severity}
                />
              </div>
            </nav>
          }
        >
          {detail}
        </ResizableSplit>
      )}
      {compact && (
        <EndpointSheet
          endpointId={endpointParam || null}
          onClose={() => setEndpointParam('')}
          onChanged={() => void level.mutate()}
          onRescan={rescan}
        />
      )}
      <DetailSheet
        open={siteList !== null}
        onOpenChange={(open) => !open && setSiteList(null)}
        width="wide"
        header={
          <DetailHeader
            title={
              siteList === 'changes'
                ? t('attackSurface.originWeb.tab.changes', 'Changes')
                : t('attackSurface.originWeb.tab.parameters', 'Parameters')
            }
            meta={[host]}
            onClose={() => setSiteList(null)}
          />
        }
      >
        {siteList === 'parameters' && (
          <OriginParametersTable assetId={assetId} onEndpoint={openEndpoint} />
        )}
        {siteList === 'changes' && (
          <OriginChangesTable assetId={assetId} onEndpoint={openEndpoint} />
        )}
      </DetailSheet>
      {crawlDialog}
    </div>
  )
}
