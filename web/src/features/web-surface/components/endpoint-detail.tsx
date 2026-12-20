'use client'

/**
 * One web endpoint (server/docs/architecture/web-surface.md, "Endpoint
 * detail"). The same body is the Web tab's detail pane on a wide screen and
 * the endpoint sheet everywhere else, so an endpoint never shows twice.
 *
 * - Header: method and path, the last answer (with its meaning on hover),
 *   Copy URL and Open (a new tab through SafeExternalLink, http and https
 *   only, no referrer), what the platform knows about it (sensitive path,
 *   sign-in) as plain words.
 * - Actions: Open the most severe finding, Retest the findings at this path
 *   (findings:verify, each finding through the API's own authorization), the
 *   rest (Rescan, Ignore) in the "..." menu; Ignore asks first.
 * - Open findings first, then the facts, then the parameter NAMES (values are
 *   never stored, so none can show).
 *
 * Every value is scan output and renders as text.
 */

import { useMemo, useState } from 'react'
import Link from '@/components/link'
import {
  ArrowLeft,
  Bug,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  ListTree,
  MoreHorizontal,
  Radar,
  RotateCcw,
} from 'lucide-react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { SafeExternalLink } from '@/components/safe-external-link'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { CopyValueButton } from '@/features/assets/components/property-value'
import { requestRetest } from '@/features/findings/api/triage-api'
import {
  DetailCallout,
  DetailField,
  DetailFieldGrid,
  DetailSection,
  DetailSections,
  DetailSheetHeader,
  EmptyState,
  ErrorState,
  RelativeTime,
  TonePill,
} from '@/features/shared'
import type { WebEndpointResponse } from '@/lib/api/generated'
import { Permission, useHasPermission } from '@/lib/permissions'
import { safeHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import { BreakText } from '@/features/shared/components/break-text'
import { useWebPaths, type WebNodeFinding } from '../api/use-web-paths'
import {
  updateWebEndpoint,
  useWebEndpoint,
  useWebEndpointParams,
  useWebPathPatterns,
} from '../api/use-web-surface'
import { DEFAULT_PATH_FILTERS, type PathFilters } from '../lib/web-paths-url'
import { PathFindingsList } from './path-findings-list'
import { AuthPill, CatalogBadge, ExcludedBadge, MethodBadge, PathText } from './web-surface-badges'

export const RISK_LABEL: Record<string, string> = {
  ssrf_candidate: 'SSRF candidate',
  redirect: 'Open redirect candidate',
  idor_candidate: 'IDOR candidate',
  file_path: 'File path',
}

export const SOURCE_LABEL: Record<string, string> = {
  crawl: 'Crawl',
  js: 'JavaScript',
  sitemap: 'Sitemap',
  robots: 'robots.txt',
  spec: 'API spec',
  har: 'HAR',
  archive: 'Archive',
  dast: 'DAST',
  probe: 'Probe',
}

/** Risk-hint and discovery-source labels in the active language. */
export function useWebLabels() {
  const { t } = useTranslation()
  return useMemo(
    () => ({
      risk: (k: string) => (RISK_LABEL[k] ? t(`attackSurface.web.risk.${k}`, RISK_LABEL[k]) : k),
      source: (k: string) =>
        SOURCE_LABEL[k] ? t(`attackSurface.web.source.${k}`, SOURCE_LABEL[k]) : k,
    }),
    [t]
  )
}

/** The reason phrases of the answers a crawl meets most (RFC 9110). */
const HTTP_REASON: Record<number, string> = {
  200: 'OK',
  201: 'Created',
  202: 'Accepted',
  204: 'No Content',
  301: 'Moved Permanently',
  302: 'Found',
  303: 'See Other',
  304: 'Not Modified',
  307: 'Temporary Redirect',
  308: 'Permanent Redirect',
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
  504: 'Gateway Timeout',
}

/** "200 OK"; a code without a known phrase stays bare; none is empty. */
export function statusText(code?: number | null): string {
  if (!code) return ''
  const reason = HTTP_REASON[code]
  return reason ? `${code} ${reason}` : String(code)
}

const KIND_LABEL: Record<string, string> = {
  page: 'Page',
  api: 'API',
  form: 'Form',
  script: 'Script',
  graphql: 'GraphQL',
  websocket: 'WebSocket',
}

/**
 * The endpoint's kind as far as it is known. The server stores "page" when a
 * tool sent no kind, so "page" counts only with an HTML answer; a JSON or XML
 * answer is an API whatever the stored kind; anything else is left out
 * rather than guessed.
 */
export function endpointKind(kind?: string, contentType?: string): string | null {
  const k = (kind ?? '').toLowerCase()
  const ct = (contentType ?? '').toLowerCase()
  if (k && k !== 'page' && k !== 'other' && KIND_LABEL[k]) return k
  if (/json|xml|graphql|protobuf|grpc/.test(ct)) return 'api'
  if (k === 'page' && ct.includes('html')) return 'page'
  return null
}

/** The endpoint's address (origin + example path), only when it is http(s). */
export function endpointUrl(origin?: string, path?: string): string | null {
  if (!origin) return null
  try {
    const u = new URL(path || '/', origin)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
    return u.toString()
  } catch {
    return null
  }
}

/**
 * The Web surface page filtered to one path across every site: the exact
 * path (its hash) is the filter, the template only names the chip.
 */
export function samePathHref(pathHash: string, pathTemplate?: string): string {
  const q = new URLSearchParams({ tab: 'endpoints', path_hash: pathHash })
  if (pathTemplate) q.set('path', pathTemplate)
  return `/attack-surface/web?${q.toString()}`
}

/** No filter: the findings of a path are listed whatever the tree hides. */
const ALL: PathFilters = { ...DEFAULT_PATH_FILTERS, hideStatic: false, includeGone: true }

/** At most this many findings are queued by one Retest. */
const RETEST_CAP = 20

function FindingsSection({
  list,
  total,
  loading,
  failed,
  onRetry,
}: {
  list: WebNodeFinding[]
  total: number
  loading: boolean
  failed: boolean
  onRetry: () => void
}) {
  const { t } = useTranslation()
  const title = t('attackSurface.web.sheet.findingsAtPath', 'Findings at this path')
  return (
    <DetailSection title={title} icon={Bug} count={total}>
      {loading ? (
        <Skeleton className="h-12 w-full" />
      ) : failed ? (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          {t('attackSurface.web.sheet.findingsFailed', 'Could not load the findings at this path.')}
          <Button variant="link" onClick={onRetry}>
            {t('common.retry', 'Retry')}
          </Button>
        </p>
      ) : list.length === 0 ? (
        <EmptyState
          icon={Bug}
          title={t('attackSurface.web.sheet.noFindingsAtPath', 'No open findings at this path.')}
        />
      ) : (
        <>
          <PathFindingsList findings={list} total={total} label={title} />
          <p className="text-xs text-muted-foreground">
            {t('attackSurface.web.sheet.anyMethod', 'Matched by path, any method.')}
          </p>
        </>
      )}
    </DetailSection>
  )
}

function ParametersSection({ endpointId }: { endpointId: string }) {
  const { t } = useTranslation()
  const labels = useWebLabels()
  const { data, isLoading } = useWebEndpointParams(endpointId)
  const list = data?.data ?? []
  const title = t('attackSurface.originWeb.tab.parameters', 'Parameters')
  return (
    <DetailSection title={title} icon={ListTree} count={list.length}>
      {isLoading ? (
        <Skeleton className="h-16 w-full" />
      ) : list.length === 0 ? (
        <EmptyState
          icon={ListTree}
          title={t('attackSurface.web.sheet.noParams', 'No parameters seen.')}
        />
      ) : (
        <>
          <ul className="divide-y rounded-md border" aria-label={title}>
            {list.map((p) => (
              <li
                key={`${p.location}:${p.name}`}
                className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm"
              >
                <Badge variant="secondary" className="font-normal">
                  {p.location}
                </Badge>
                <span className="font-mono [overflow-wrap:anywhere]">
                  <BreakText>{p.name}</BreakText>
                </span>
                {p.type_hint && (
                  <span className="text-xs text-muted-foreground">{p.type_hint}</span>
                )}
                {p.required && (
                  <span className="text-xs text-muted-foreground">
                    {t('attackSurface.web.sheet.required', 'required')}
                  </span>
                )}
                {p.sensitive && (
                  <Badge variant="outline" className="font-normal">
                    {p.sensitive}
                  </Badge>
                )}
                {(p.risk_hints ?? []).map((r) => (
                  <TonePill key={r} tone="warning" label={labels.risk(r)} />
                ))}
              </li>
            ))}
          </ul>
          <p className="text-xs text-muted-foreground">
            {t('attackSurface.web.sheet.valuesNeverStored', 'Values are never stored.')}
          </p>
        </>
      )}
    </DetailSection>
  )
}

export interface EndpointDetailProps {
  endpointId: string
  /**
   * "pane": the Web tab's detail pane (the tree beside it names the site);
   * "sheet": inside the endpoint sheet, which also names the site.
   */
  variant: 'pane' | 'sheet'
  /** Pane only: back to the endpoints of the selected path. */
  onBack?: () => void
  /** Called after a state change, so the list can refresh. */
  onChanged?: (e: WebEndpointResponse) => void
  /** Starts a scan of the site (the caller's scan gate); no callback, no Rescan. */
  onRescan?: () => void
}

export function EndpointDetail({
  endpointId,
  variant,
  onBack,
  onChanged,
  onRescan,
}: EndpointDetailProps) {
  const { t } = useTranslation()
  const labels = useWebLabels()
  const canWrite = useHasPermission(Permission.AssetsWrite)
  const canVerify = useHasPermission(Permission.FindingsVerify)
  const { data: ep, error, isLoading, mutate } = useWebEndpoint(endpointId)
  const findings = useWebPaths(
    ep?.origin_asset_id && ep.path_template ? ep.origin_asset_id : null,
    ep?.path_template ?? '/',
    ALL,
    { here: true, findings: true, perPage: 0 }
  )
  // How many sites serve the same path: one grouped row of the path patterns
  // read, filtered by the path's hash (the server applies tenant and scope).
  const pattern = useWebPathPatterns(
    { pathHash: ep?.path_hash || undefined },
    { page: 1, perPage: 1 },
    !!ep?.path_hash
  )
  const [saving, setSaving] = useState(false)
  const [confirmIgnore, setConfirmIgnore] = useState(false)
  const [confirmRetest, setConfirmRetest] = useState(false)
  const [retesting, setRetesting] = useState(false)

  // A failed read says so, with Retry (and Back in the pane), never an endless skeleton.
  if (error && !ep) {
    return (
      <div className="flex min-w-0 flex-col gap-2 p-4" data-testid="endpoint-detail-error">
        <ErrorState
          title={t('attackSurface.web.sheet.title', 'Web endpoint')}
          error={error}
          onRetry={() => void mutate()}
        />
        {variant === 'pane' && onBack && (
          <div>
            <Button variant="link" onClick={onBack}>
              <ArrowLeft aria-hidden />
              {t('attackSurface.web.sheet.back', 'All endpoints here')}
            </Button>
          </div>
        )}
      </div>
    )
  }

  if (isLoading || !ep) {
    return (
      <div className="space-y-3 p-4" aria-busy data-testid="endpoint-detail-loading">
        <Skeleton className="h-6 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
        <Skeleton className="h-24 w-full" />
      </div>
    )
  }

  const list = findings.data?.node_findings ?? []
  const total = findings.data?.node_finding_total ?? list.length
  const top = list[0]
  const url = endpointUrl(ep.origin, ep.example_path || ep.path_template)
  const openUrl = url ? safeHref(url, { allowRelative: false }) : null
  const status = statusText(ep.last_status)
  const kind = endpointKind(ep.kind, ep.content_type)
  const showExample = !!ep.example_path && ep.example_path !== ep.path_template
  const ignored = ep.state === 'ignored'
  const sites = pattern.rows[0]?.origin_count

  const setIgnored = async (next: boolean) => {
    if (!ep.id) return
    setSaving(true)
    try {
      const updated = await updateWebEndpoint(ep.id, { state: next ? 'ignored' : 'active' })
      await mutate(updated, { revalidate: false })
      onChanged?.(updated)
      toast.success(
        updated.state === 'ignored'
          ? t('attackSurface.web.sheet.ignored', 'Endpoint ignored')
          : t('attackSurface.web.sheet.restored', 'Endpoint restored')
      )
      setConfirmIgnore(false)
    } catch {
      toast.error(t('attackSurface.web.sheet.updateFailed', 'Could not update the endpoint'))
    } finally {
      setSaving(false)
    }
  }

  const runRetest = async () => {
    const ids = list.slice(0, RETEST_CAP).map((f) => f.id)
    setRetesting(true)
    try {
      const res = await Promise.allSettled(ids.map((id) => requestRetest(id)))
      const queued = res.filter((r) => r.status === 'fulfilled').length
      const failed = res.length - queued
      if (queued > 0)
        toast.success(
          t(
            'attackSurface.web.sheet.retestQueued',
            '{count, plural, one {# retest queued} other {# retests queued}}',
            { count: queued }
          ),
          failed > 0
            ? {
                description: t(
                  'attackSurface.web.sheet.retestFailedSome',
                  '{count} could not be queued',
                  { count: failed }
                ),
              }
            : undefined
        )
      else toast.error(t('attackSurface.web.sheet.retestFailed', 'Could not queue the retests'))
      setConfirmRetest(false)
    } finally {
      setRetesting(false)
    }
  }

  const menu: ActionMenuEntry[] = []
  if (onRescan)
    menu.push({
      id: 'rescan',
      label: t('attackSurface.web.sheet.rescan', 'Rescan site'),
      icon: Radar,
      onSelect: onRescan,
    })
  if (canWrite)
    menu.push(
      ignored
        ? {
            id: 'restore',
            label: t('attackSurface.web.sheet.restore', 'Restore'),
            icon: Eye,
            onSelect: () => void setIgnored(false),
          }
        : {
            id: 'ignore',
            label: t('attackSurface.web.sheet.ignore', 'Ignore'),
            icon: EyeOff,
            destructive: true,
            onSelect: () => setConfirmIgnore(true),
          }
    )
  const moreLabel = t('common.actionMenu.more', 'More actions')

  const actions = (
    <>
      {top && (
        <Button size="sm" asChild>
          <Link href={`/findings/${encodeURIComponent(top.id)}`}>
            <Bug aria-hidden />
            {total > 1
              ? t('attackSurface.web.sheet.openTopFinding', 'Open top finding')
              : t('attackSurface.web.sheet.openFinding', 'Open finding')}
          </Link>
        </Button>
      )}
      {top && canVerify && (
        <Button size="sm" variant="outline" onClick={() => setConfirmRetest(true)}>
          <RotateCcw aria-hidden />
          {t('attackSurface.web.sheet.retest', 'Retest')}
        </Button>
      )}
      {ep.path_hash && sites !== 1 && (
        <Button size="sm" variant="ghost" asChild>
          <Link
            href={safeHref(samePathHref(ep.path_hash, ep.path_template)) ?? '/attack-surface/web'}
            data-testid="same-path-link"
          >
            <Globe aria-hidden />
            {sites && sites > 1
              ? t(
                  'attackSurface.web.sheet.onSites',
                  '{count, plural, one {On # asset} other {On # assets}}',
                  {
                    count: sites,
                  }
                )
              : t('attackSurface.web.sheet.onAllAssets', 'On all assets')}
          </Link>
        </Button>
      )}
      {menu.length > 0 && (
        <ActionMenu
          items={menu}
          keepMenu
          title={ep.path_template ?? moreLabel}
          label={moreLabel}
          trigger={
            <Button variant="ghost" size="icon" aria-label={moreLabel}>
              <MoreHorizontal className="size-4" aria-hidden />
            </Button>
          }
        />
      )}
    </>
  )

  return (
    <div
      className={cn('flex min-w-0 flex-col', variant === 'sheet' && 'pb-6')}
      data-testid="endpoint-detail"
      data-variant={variant}
    >
      {variant === 'pane' && onBack && (
        <div>
          <Button variant="link" onClick={onBack}>
            <ArrowLeft aria-hidden />
            {t('attackSurface.web.sheet.back', 'All endpoints here')}
          </Button>
        </div>
      )}
      <DetailSheetHeader
        className={variant === 'pane' ? 'px-0 sm:px-0' : undefined}
        icon={variant === 'sheet' ? Globe : undefined}
        title={
          <span className="flex min-w-0 flex-wrap items-center gap-2">
            <MethodBadge method={ep.method} />
            <PathText path={ep.path_template} />
            {url && (
              <span className="inline-flex items-center gap-1">
                <CopyValueButton text={url} className="size-7" />
                {openUrl && (
                  <SafeExternalLink
                    href={openUrl}
                    urlOptions={{ allowRelative: false }}
                    aria-label={t('attackSurface.web.sheet.openUrl', 'Open in a new tab')}
                    title={t('attackSurface.web.sheet.openUrl', 'Open in a new tab')}
                    className="inline-flex size-7 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
                  >
                    <ExternalLink className="size-3.5" aria-hidden />
                  </SafeExternalLink>
                )}
              </span>
            )}
          </span>
        }
        subtitle={variant === 'sheet' ? ep.origin : undefined}
        badges={
          <>
            {status && (
              <TonePill
                tone={(ep.last_status ?? 0) >= 500 ? 'warning' : 'muted'}
                label={status}
                title={t('attackSurface.web.sheet.statusHint', 'Last answer: {status}', {
                  status,
                })}
              />
            )}
            <CatalogBadge entry={ep.catalog} explained />
            {ep.auth_state && ep.auth_state !== 'unknown' && <AuthPill state={ep.auth_state} />}
            {!ep.in_scope && <ExcludedBadge exclusionId={ep.exclusion_id} />}
            {ignored && (
              <TonePill tone="muted" label={t('attackSurface.web.state.ignored', 'Ignored')} />
            )}
            {ep.state === 'gone' && (
              <TonePill
                tone="muted"
                label={t('attackSurface.web.state.gone', 'Gone')}
                title={t('attackSurface.web.state.goneHint', 'Not seen for 30 days')}
              />
            )}
          </>
        }
        actions={actions}
      />
      <DetailSections className={cn('space-y-6', variant === 'sheet' && 'px-4 sm:px-6')}>
        {!ep.in_scope && (
          <DetailCallout
            tone="warning"
            title={t('attackSurface.web.sheet.neverTested', 'Never tested')}
            actions={
              <Button variant="outline" size="sm" asChild>
                <Link href="/scope?tab=exclusions">
                  {t('attackSurface.web.sheet.openExclusion', 'Open the exclusion')}
                </Link>
              </Button>
            }
          >
            {t(
              'attackSurface.web.sheet.neverTestedShort',
              'Under a scope exclusion: no scan sends anything here. No findings does not mean safe.'
            )}
          </DetailCallout>
        )}
        <FindingsSection
          list={list}
          total={total}
          loading={findings.isLoading && !findings.data}
          failed={!!findings.error && !findings.data}
          onRetry={() => void findings.mutate()}
        />
        <DetailSection title={t('attackSurface.web.sheet.details', 'Details')}>
          <DetailFieldGrid>
            {variant === 'sheet' && (
              <DetailField label={t('attackSurface.web.sheet.origin', 'Site')}>
                <Link href={`/assets/${ep.origin_asset_id}`} className="hover:underline">
                  {ep.origin}
                </Link>
              </DetailField>
            )}
            {showExample && (
              <DetailField label={t('attackSurface.web.sheet.examplePath', 'Example path')}>
                <PathText path={ep.example_path} />
              </DetailField>
            )}
            {kind && (
              <DetailField label={t('attackSurface.web.sheet.kind', 'Type')}>
                {t(`attackSurface.web.kind.${kind}`, KIND_LABEL[kind])}
              </DetailField>
            )}
            <DetailField label={t('attackSurface.web.sheet.contentType', 'Content type')}>
              {ep.content_type || undefined}
            </DetailField>
            <DetailField label={t('attackSurface.web.sheet.foundBy', 'Found by')}>
              {(ep.sources ?? []).map((s) => labels.source(s)).join(', ') || undefined}
            </DetailField>
            <DetailField label={t('attackSurface.web.sheet.technologies', 'Technologies')}>
              {(ep.technologies ?? []).join(', ') || undefined}
            </DetailField>
            <DetailField label={t('attackSurface.web.sheet.labels', 'Labels')}>
              {(ep.labels ?? []).join(', ') || undefined}
            </DetailField>
            <DetailField label={t('attackSurface.web.sheet.firstSeen', 'First seen')}>
              <RelativeTime date={ep.first_seen_at} past />
            </DetailField>
            <DetailField label={t('attackSurface.web.col.lastSeen', 'Last seen')}>
              <span className="inline-flex flex-wrap items-baseline gap-x-1">
                <RelativeTime date={ep.last_seen_at} past />
                {ep.last_tool && (
                  <span className="text-muted-foreground">
                    {t('attackSurface.web.sheet.byTool', 'by {tool}', { tool: ep.last_tool })}
                  </span>
                )}
              </span>
            </DetailField>
            <DetailField label={t('attackSurface.web.sheet.lastChanged', 'Last changed')}>
              {ep.last_changed_at ? <RelativeTime date={ep.last_changed_at} /> : undefined}
            </DetailField>
          </DetailFieldGrid>
        </DetailSection>
        {ep.id && <ParametersSection endpointId={ep.id} />}
      </DetailSections>
      <ConfirmDialog
        open={confirmIgnore}
        onOpenChange={setConfirmIgnore}
        title={t('attackSurface.web.sheet.ignoreTitle', 'Ignore this endpoint?')}
        desc={t(
          'attackSurface.web.sheet.ignoreDesc',
          'It leaves the lists and counts. Restore it any time.'
        )}
        confirmText={t('attackSurface.web.sheet.ignore', 'Ignore')}
        destructive
        isLoading={saving}
        handleConfirm={() => setIgnored(true)}
      />
      <ConfirmDialog
        open={confirmRetest}
        onOpenChange={setConfirmRetest}
        title={t('attackSurface.web.sheet.retestTitle', 'Retest the findings here?')}
        desc={t(
          'attackSurface.web.sheet.retestDesc',
          '{count, plural, one {Re-checks # open finding at this path.} other {Re-checks # open findings at this path.}}',
          { count: Math.min(list.length, RETEST_CAP) }
        )}
        confirmText={t('attackSurface.web.sheet.retest', 'Retest')}
        isLoading={retesting}
        handleConfirm={runRetest}
      />
    </div>
  )
}
