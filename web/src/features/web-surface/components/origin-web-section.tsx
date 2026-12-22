'use client'

/**
 * The parts of an origin asset's Web tab (http_service, website) beside its
 * path tree: the site summary (counts, security headers, cookie flags) shown
 * at the tree's root, and the site's parameters and changes, each a table in
 * an overlay. They reuse the tables and the data-scoped list endpoints of the
 * Web surface page, filtered by this origin. Everything shown is scan output
 * and renders as text: no HTML, no raw links.
 */

import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Download, ShieldQuestion } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  EmptyState,
  ErrorState,
  FilterSelect,
  MetricStrip,
  StackedCell,
  TonePill,
  type MetricStripItem,
} from '@/features/shared'
import type { WebEndpointResponse } from '@/lib/api/generated'
import {
  useWebEndpointEvents,
  useWebEndpointStats,
  useWebEndpoints,
  useWebEndpointsParams,
  useWebPathCatalog,
} from '../api/use-web-surface'
import type { EndpointFilters } from '../lib/web-surface-url'
import { flattenParams, type ParamRow } from '../lib/origin-params'
import {
  POSTURE_HEADER_NAME,
  readPosture,
  type OriginPosture,
  type PostureCookie,
} from '../lib/origin-posture'
import { downloadCsv, eventsCsv, fetchAllEvents, paramsCsv } from '../lib/web-csv'
import { RISK_LABEL, useWebLabels } from './endpoint-detail'
import { MethodBadge, PathText } from './web-surface-badges'
import { EVENT_KINDS, num, useEventColumns } from './web-surface-columns'
import { DEFAULT_TABLE_PAGE_SIZE } from '@/lib/page-size-options'

const PAGE_SIZES = [20, 50, 100]

/** Opens one endpoint (the tab's detail pane, or the sheet on a narrow screen). */
type OnEndpoint = (endpointId: string) => void

/**
 * Whether an asset is a web origin: stored as a service with the http
 * sub-type (what ingest writes for an origin), or by the legacy type names.
 */
export function isWebOriginType(type: string | undefined, subType?: string | null): boolean {
  return type === 'http_service' || type === 'website' || (type === 'service' && subType === 'http')
}

function usePaging() {
  const [pageIndex, setPageIndex] = useState(0)
  const [pageSize, setPageSize] = useState(DEFAULT_TABLE_PAGE_SIZE)
  return {
    pagination: { pageIndex, pageSize },
    setPagination: (n: { pageIndex: number; pageSize: number }) => {
      setPageIndex(n.pageIndex)
      setPageSize(n.pageSize)
    },
    page: { page: pageIndex + 1, perPage: pageSize },
    reset: () => setPageIndex(0),
  }
}

function ExportButton({ onClick, busy }: { onClick: () => void; busy: boolean }) {
  const { t } = useTranslation()
  return (
    <Button variant="outline" size="sm" onClick={onClick} disabled={busy}>
      <Download className="h-4 w-4" aria-hidden />
      {t('attackSurface.originWeb.export', 'Export CSV')}
    </Button>
  )
}

function useExport() {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const run = async (build: () => Promise<string>, name: string) => {
    setBusy(true)
    try {
      downloadCsv(await build(), `${name}.csv`)
    } catch {
      toast.error(t('attackSurface.originWeb.exportFailed', 'Could not export. Try again.'))
    } finally {
      setBusy(false)
    }
  }
  return { busy, run }
}

function flagPill(t: ReturnType<typeof useTranslation>['t'], label: string, on: boolean | null) {
  if (on === null)
    return (
      <TonePill
        tone="muted"
        label={`${label}: ${t('attackSurface.originWeb.posture.unknown', 'Unknown')}`}
      />
    )
  return <TonePill tone={on ? 'success' : 'warning'} label={label} />
}

function CookieRow({ cookie }: { cookie: PostureCookie }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-wrap items-center gap-2 py-2">
      <span className="font-mono text-sm break-all">{cookie.name}</span>
      {flagPill(t, t('attackSurface.originWeb.cookie.secure', 'Secure'), cookie.secure)}
      {flagPill(t, t('attackSurface.originWeb.cookie.httpOnly', 'HttpOnly'), cookie.httpOnly)}
      {cookie.sameSite && (
        <Badge variant="outline" className="font-normal">
          {/* i18n-ok: the HTTP cookie attribute name */}
          {`SameSite ${cookie.sameSite}`}
        </Badge>
      )}
    </li>
  )
}

/** Header posture card: which security headers the origin sends, and its cookie flags. */
export function PostureCard({ posture }: { posture: OriginPosture | null }) {
  const { t } = useTranslation()
  if (!posture) {
    return (
      <EmptyState
        icon={ShieldQuestion}
        title={t('attackSurface.originWeb.posture.emptyTitle', 'No header data yet')}
        description={t(
          'attackSurface.originWeb.posture.emptyHint',
          'Security headers appear here after a sensor inspects this origin. Names and cookie flags are kept, never values.'
        )}
      />
    )
  }
  const missing = posture.headers.filter((h) => !h.present).length
  return (
    <div className="space-y-4">
      <div>
        <p className="mb-2 text-sm text-muted-foreground">
          {missing === 0
            ? t(
                'attackSurface.originWeb.posture.allPresent',
                'All listed security headers are present.'
              )
            : t(
                'attackSurface.originWeb.posture.missingCount',
                '{count} of {total} security headers are missing.',
                {
                  count: missing,
                  total: posture.headers.length,
                }
              )}
        </p>
        <ul
          className="flex flex-wrap gap-2"
          aria-label={t('attackSurface.originWeb.posture.headers', 'Security headers')}
        >
          {posture.headers.map((h) => (
            <li key={h.key}>
              <TonePill
                tone={h.present ? 'success' : 'warning'}
                label={`${POSTURE_HEADER_NAME[h.key]}: ${
                  h.present
                    ? t('attackSurface.originWeb.posture.present', 'Present')
                    : t('attackSurface.originWeb.posture.missing', 'Missing')
                }`}
              />
            </li>
          ))}
        </ul>
      </div>
      {posture.cookies.length > 0 && (
        <div>
          <p className="text-sm font-medium">{t('attackSurface.originWeb.cookies', 'Cookies')}</p>
          <ul className="divide-y" aria-label={t('attackSurface.originWeb.cookies', 'Cookies')}>
            {posture.cookies.map((c) => (
              <CookieRow key={c.name} cookie={c} />
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

/**
 * The site as a whole, at the root of the path tree: what needs a look
 * (sensitive paths answering without sign-in, paths never tested) and the
 * security headers and cookie flags the site sends.
 */
export function OriginSiteSummary({
  assetId,
  properties,
  onUntested,
}: {
  assetId: string
  /** The asset's properties (`asset.metadata`), read for `http_posture`. */
  properties?: unknown
  /** Shows the paths under a scope exclusion (the tree's scope filter). */
  onUntested?: () => void
}) {
  const { t } = useTranslation()
  const filters: EndpointFilters = useMemo(() => ({ originAssetId: assetId }), [assetId])
  const stats = useWebEndpointStats(filters)
  const s = stats.data
  const items: MetricStripItem[] = [
    {
      key: 'unauth',
      label: t('attackSurface.originWeb.metric.unauth', 'Sensitive, no auth'),
      value: num(s?.unauth_sensitive),
      tone: 'danger',
    },
    {
      key: 'untested',
      label: t('attackSurface.originWeb.metric.untested', 'Excluded, untested'),
      value: num(s?.excluded_untested),
      tone: 'warning',
      onClick: onUntested,
    },
  ]
  const posture = useMemo(() => readPosture(properties), [properties])
  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="origin-site-summary">
      <MetricStrip
        loading={stats.isLoading && !s}
        error={stats.error && !s ? stats.error : undefined}
        items={items}
      />
      <section className="flex min-w-0 flex-col gap-2" aria-labelledby="origin-site-headers">
        <h4 id="origin-site-headers" className="text-sm font-medium">
          {t('attackSurface.originWeb.posture.headers', 'Security headers')}
        </h4>
        <PostureCard posture={posture} />
      </section>
    </div>
  )
}

/** Every parameter name of the site, one row per endpoint and name (values are never stored). */
export function OriginParametersTable({
  assetId,
  onEndpoint,
}: {
  assetId: string
  onEndpoint: OnEndpoint
}) {
  const { t } = useTranslation()
  const labels = useWebLabels()
  const paging = usePaging()
  const [risk, setRisk] = useState('')
  const filters: EndpointFilters = useMemo(() => ({ originAssetId: assetId }), [assetId])
  // The API lists parameters per endpoint, so the table pages over the
  // endpoints that have some and flattens the parameters of this page.
  const list = useWebEndpoints(filters, paging.page)
  const withParams = useMemo<WebEndpointResponse[]>(
    () => list.rows.filter((e) => e.id && num(e.param_count) > 0),
    [list.rows]
  )
  const ids = useMemo(() => withParams.map((e) => e.id as string), [withParams])
  const params = useWebEndpointsParams(ids)
  const all = useMemo(
    () => (params.lists ? flattenParams(withParams, params.lists) : []),
    [withParams, params.lists]
  )
  const rows = useMemo(
    () => (risk ? all.filter((p) => (p.risk_hints ?? []).includes(risk)) : all),
    [all, risk]
  )
  const exp = useExport()

  const columns = useMemo<ColumnDef<ParamRow>[]>(
    () => [
      {
        id: 'name',
        header: t('attackSurface.originWeb.param.name', 'Parameter'),
        enableSorting: false,
        cell: ({ row }) => <span className="font-mono text-sm break-all">{row.original.name}</span>,
      },
      {
        id: 'location',
        header: t('attackSurface.originWeb.param.location', 'In'),
        enableSorting: false,
        cell: ({ row }) => (
          <Badge variant="outline" className="font-normal">
            {row.original.location}
          </Badge>
        ),
      },
      {
        id: 'endpoint',
        header: t('attackSurface.web.col.endpoint', 'Endpoint'),
        enableSorting: false,
        cell: ({ row }) => (
          <div className="flex min-w-0 items-start gap-2">
            <MethodBadge method={row.original.method} />
            <StackedCell
              truncate
              className="max-w-[360px]"
              primary={<PathText path={row.original.pathTemplate} />}
            />
          </div>
        ),
      },
      {
        id: 'risk',
        header: t('attackSurface.originWeb.param.risk', 'Risk hints'),
        enableSorting: false,
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            {(row.original.risk_hints ?? []).map((h) => (
              <Badge key={h} variant="secondary" className="font-normal">
                {labels.risk(h)}
              </Badge>
            ))}
          </div>
        ),
      },
      {
        id: 'sensitive',
        header: t('attackSurface.web.col.sensitive', 'Sensitive'),
        enableSorting: false,
        cell: ({ row }) =>
          row.original.sensitive ? (
            <TonePill tone="warning" label={String(row.original.sensitive)} />
          ) : null,
      },
      {
        id: 'sources',
        header: t('attackSurface.originWeb.param.sources', 'Sources'),
        enableSorting: false,
        cell: ({ row }) => (
          <span className="text-sm">
            {(row.original.sources ?? []).map((s) => labels.source(s)).join(', ')}
          </span>
        ),
      },
    ],
    [t, labels]
  )

  const hints = useMemo(() => {
    const set = new Set<string>(Object.keys(RISK_LABEL))
    for (const p of all) for (const h of p.risk_hints ?? []) set.add(h)
    return [...set]
  }, [all])

  return (
    <DataTable
      columns={columns}
      data={rows}
      getRowId={(p) => `${p.endpointId}:${p.location}:${p.name}`}
      onRowClick={(p) => p.endpointId && onEndpoint(p.endpointId)}
      showSearch={false}
      showColumnToggle={false}
      toolbarStart={
        <FilterSelect<string>
          label={t('attackSurface.originWeb.param.riskFilter', 'Risk hint')}
          value={risk}
          options={hints.map((h) => ({ value: h, label: labels.risk(h) }))}
          onChange={(v) => setRisk(v ?? '')}
        />
      }
      toolbarEnd={
        <ExportButton
          busy={exp.busy}
          onClick={() =>
            void exp.run(
              async () =>
                paramsCsv(rows, [
                  t('attackSurface.originWeb.param.name', 'Parameter'),
                  t('attackSurface.originWeb.param.location', 'In'),
                  t('attackSurface.originWeb.csv.method', 'Method'),
                  t('attackSurface.originWeb.csv.path', 'Path'),
                  t('attackSurface.originWeb.param.risk', 'Risk hints'),
                  t('attackSurface.web.col.sensitive', 'Sensitive'),
                ]),
              'web-parameters'
            )
          }
        />
      }
      isLoading={(list.isLoading || params.isLoading) && rows.length === 0}
      errorState={
        (list.error || params.error) && !list.isLoading ? (
          <ErrorState
            title={t('attackSurface.originWeb.errorTitle', 'web surface')}
            error={list.error ?? params.error}
            onRetry={() => list.mutate()}
          />
        ) : undefined
      }
      manualPagination
      rowCount={list.total}
      pagination={paging.pagination}
      onPaginationChange={paging.setPagination}
      pageSizeOptions={PAGE_SIZES}
      emptyMessage={t('attackSurface.originWeb.params.empty', 'No parameters recorded')}
      emptyDescription={t(
        'attackSurface.originWeb.params.emptyHint',
        'Parameter names appear after a crawl finds forms, queries or API specs. Values are never stored.'
      )}
    />
  )
}

/** New, gone and changed endpoints of the site, newest first. */
export function OriginChangesTable({
  assetId,
  onEndpoint,
}: {
  assetId: string
  onEndpoint: OnEndpoint
}) {
  const { t } = useTranslation()
  const paging = usePaging()
  const [kind, setKind] = useState('')
  const filters = useMemo(
    () => ({ originAssetId: assetId, kind: kind || undefined }),
    [assetId, kind]
  )
  const list = useWebEndpointEvents(filters, paging.page)
  const { data: catalog } = useWebPathCatalog()
  const catalogByKey = useMemo(() => {
    const m = new Map<string, NonNullable<NonNullable<typeof catalog>['entries']>[number]>()
    for (const e of catalog?.entries ?? []) if (e.key) m.set(e.key, e)
    return m
  }, [catalog])
  const columns = useEventColumns(catalogByKey)
  const exp = useExport()
  return (
    <DataTable
      columns={columns}
      data={list.rows}
      getRowId={(e) => e.id ?? ''}
      onRowClick={(e) => e.endpoint_id && onEndpoint(e.endpoint_id)}
      showSearch={false}
      showColumnToggle={false}
      toolbarStart={
        <FilterSelect<string>
          label={t('attackSurface.originWeb.changes.kind', 'Change')}
          value={kind}
          options={Object.entries(EVENT_KINDS).map(([k, label]) => ({
            value: k,
            label: t(`attackSurface.web.event.${k}`, label),
          }))}
          onChange={(v) => {
            setKind(v ?? '')
            paging.reset()
          }}
        />
      }
      toolbarEnd={
        <ExportButton
          busy={exp.busy}
          onClick={() =>
            void exp.run(
              async () =>
                eventsCsv(await fetchAllEvents(filters), [
                  t('attackSurface.web.col.when', 'When'),
                  t('attackSurface.web.col.change', 'Change'),
                  t('attackSurface.originWeb.csv.method', 'Method'),
                  t('attackSurface.originWeb.csv.path', 'Path'),
                  t('attackSurface.originWeb.csv.catalog', 'Catalog entry'),
                ]),
              'web-changes'
            )
          }
        />
      }
      isLoading={list.isLoading && list.rows.length === 0}
      errorState={
        list.error && !list.isLoading ? (
          <ErrorState
            title={t('attackSurface.originWeb.errorTitle', 'web surface')}
            error={list.error}
            onRetry={() => list.mutate()}
          />
        ) : undefined
      }
      manualPagination
      rowCount={list.total}
      pagination={paging.pagination}
      onPaginationChange={paging.setPagination}
      pageSizeOptions={PAGE_SIZES}
      emptyMessage={t('attackSurface.web.noChanges', 'No changes')}
      emptyDescription={t(
        'attackSurface.web.noChangesHint',
        'New, gone and changed endpoints appear here after each crawl.'
      )}
    />
  )
}
