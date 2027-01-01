'use client'

/**
 * CI runs: the executions of CI pipelines (api RFC-051). A run is not a
 * sensor row: it has no heartbeat; it belongs to a pipeline (listed on the
 * Sensors page in runner mode) and a repository asset, and carries its
 * commit, branch, pull request, pipeline and actor from the CI provider's
 * verified token. Shown on the CI/CD integration page, under Runs.
 */

import { runRef } from '../lib/run-ref'
import { RunRefLabel } from './run-ref-label'
import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import Link from '@/components/link'
import {
  ExternalLink,
  FolderGit2,
  Plug,
  ShieldAlert,
  Settings,
  ShieldCheck,
  Workflow,
} from 'lucide-react'
import {
  DataTable,
  DETAIL_SHEET_WIDTH,
  EmptyState,
  ContextFilterChips,
  ErrorState,
  FilterSelect,
  PageHeader,
  PageStack,
  RelativeTime,
  StackedCell,
  TruncatedText,
} from '@/features/shared'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { cn } from '@/lib/utils'
import { ProviderIcon } from '@/features/scm-connections'
import { useListParams } from '@/hooks/use-list-params'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Permission, usePermissions } from '@/lib/permissions'
import { safeHref } from '@/lib/safe-href'
import { ApiClientError } from '@/lib/api/error-handler'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { SafeExternalLink } from '@/components/safe-external-link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
  SheetBody,
} from '@/components/ui/sheet'
import { useAsset } from '@/features/assets/hooks/use-assets'
import { useCIRun, useCIRuns } from '../api/use-ci'
import {
  baselineCounts,
  missingCodeHost,
  notShownCounts,
  reasonFindings,
  runAttempts,
} from '../lib/gate-settings'
import { INFO_REASON_CODES, PROVIDER_LABEL, REASON_LABEL, shortSHA } from '../lib/ci'
import { repositoryPath } from '../lib/pipeline'
import { runScanLines } from '../lib/scan-health'
import { HealthLines } from './ci-pipeline-cells'
import type { CIGateReason, CIRun, CIVerdictFilter } from '../types'
import { CIOverrides } from './ci-overrides'
import { useTranslation } from '@/context/i18n-provider'
import { CICloseRefusal } from './ci-close-refusal'
import { CIOverrideDialog } from './ci-override-dialog'
import { CISetupEntry } from './ci-setup-wizard'
import { useCIRunsOnly } from '../lib/runs-only'
import { formatDate } from '@/lib/app-locale'

/** Whether a load error is a 404: the run is missing or out of the caller's data scope. */
function isNotFound(error: unknown): boolean {
  if (error instanceof ApiClientError) return error.isNotFoundError()
  return (error as { statusCode?: number } | null)?.statusCode === 404
}

export function VerdictBadge({
  verdict,
  wouldFail,
  status,
}: {
  verdict?: string
  wouldFail?: boolean
  status?: string
}) {
  const { t } = useTranslation()
  if (verdict === 'fail')
    return <Badge variant="destructive">{t('scans.ci.verdict.fail', 'Fail')}</Badge>
  if (verdict === 'pass' && wouldFail)
    return (
      <Badge variant="outline">
        {t('scans.ci.verdict.passOverride', 'Pass (override or warn)')}
      </Badge>
    )
  if (verdict === 'pass')
    return <Badge variant="outline">{t('scans.ci.verdict.pass', 'Pass')}</Badge>
  if (status === 'running')
    return <Badge variant="secondary">{t('scans.ci.verdict.running', 'Running')}</Badge>
  return <Badge variant="secondary">{t('scans.ci.verdict.none', 'No verdict')}</Badge>
}

/**
 * The run's findings link from the verdict, as a console path: the API
 * builds it on the console's base URL; only a path on this console is
 * followed.
 */
export function consolePath(url?: string): string | null {
  if (!url) return null
  if (url.startsWith('/') && !url.startsWith('//')) return url
  try {
    const u = new URL(url)
    if (typeof window !== 'undefined' && u.origin !== window.location.origin) return null
    return u.pathname + u.search
  } catch {
    return null
  }
}

/** "Attempt 2 of 3" for a retried commit; nothing for a single run. */
export function RunAttempt({ attempt }: { attempt?: { attempt: number; of: number } }) {
  const { t } = useTranslation()
  if (!attempt) return null
  return (
    <span className="font-sans text-muted-foreground" data-testid="ci-run-attempt">
      {', '}
      {t('scans.ci.runAttempt', 'Attempt {attempt} of {of}', {
        attempt: attempt.attempt,
        of: attempt.of,
      })}
    </span>
  )
}

function RefCell({ run, attempt }: { run: CIRun; attempt?: { attempt: number; of: number } }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="truncate text-sm">
        <RunRefLabel value={runRef(run)} pullRequest={run.pull_request} />
      </span>
      <span className="font-mono text-xs text-muted-foreground">
        {shortSHA(run.commit_sha)}
        <RunAttempt attempt={attempt} />
      </span>
    </div>
  )
}

type TFn = ReturnType<typeof useTranslation>['t']

export interface CIRunsViewProps {
  /** Inside another page (the Sensors page): no page header of its own. */
  embedded?: boolean
  /** Controls placed before the verdict filter (the page's own switches). */
  toolbarStart?: React.ReactNode
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const VERDICTS: readonly CIVerdictFilter[] = ['pass', 'fail', 'none']

/** A verdict filter from the URL; anything unknown is no filter. */
function asVerdict(raw: string): CIVerdictFilter {
  return VERDICTS.includes(raw as CIVerdictFilter) ? (raw as CIVerdictFilter) : ''
}

export function runColumns(
  t: TFn,
  locale: string,
  attempts: Map<string, { attempt: number; of: number }>
): ColumnDef<CIRun>[] {
  return [
    {
      id: 'repository',
      header: t('scans.ci.col.repository', 'Repository'),
      cell: ({ row }) => {
        const run = row.original
        return (
          <div className="flex min-w-0 items-center gap-2">
            <span
              className="shrink-0 text-muted-foreground"
              title={PROVIDER_LABEL[run.provider ?? '']}
            >
              <ProviderIcon provider={run.provider ?? ''} />
              <span className="sr-only">{PROVIDER_LABEL[run.provider ?? ''] ?? run.provider}</span>
            </span>
            <StackedCell
              truncate
              primary={repositoryPath(run.repository)}
              secondary={
                [run.workflow, run.fork ? t('scans.ci.fork', 'fork') : '']
                  .filter(Boolean)
                  .join(', ') || undefined
              }
            />
          </div>
        )
      },
    },
    {
      id: 'verdict',
      header: t('scans.ci.col.verdict', 'Verdict'),
      cell: ({ row }) => (
        <VerdictBadge
          verdict={row.original.verdict}
          wouldFail={row.original.would_fail}
          status={row.original.status}
        />
      ),
    },
    {
      id: 'ref',
      header: t('scans.ci.col.ref', 'Ref'),
      cell: ({ row }) => (
        <RefCell run={row.original} attempt={attempts.get(row.original.id ?? '')} />
      ),
    },
    {
      id: 'findings',
      header: t('scans.ci.col.findings', 'Findings'),
      cell: ({ row }) => <span className="tabular-nums">{row.original.findings_count ?? 0}</span>,
    },
    {
      id: 'actor',
      header: t('scans.ci.col.actor', 'Actor'),
      cell: ({ row }) => <span className="truncate text-sm">{row.original.actor}</span>,
    },
    {
      id: 'started',
      header: t('scans.ci.col.started', 'Started'),
      cell: ({ row }) => (
        <RelativeTime
          date={row.original.created_at}
          past
          className="text-sm text-muted-foreground"
        />
      ),
    },
  ]
}

export function CIRunsView({ embedded = false, toolbarStart }: CIRunsViewProps) {
  const { t, locale } = useTranslation()
  const list = useListParams({
    filters: { verdict: '', repository: '' },
    defaultPageSize: 25,
  })
  const verdict = asVerdict(list.filters.verdict)
  // The open run lives in the URL (?run=), so a run can be linked and shared
  // (verdict links from the API land here).
  const [runParam, setRunParam] = useUrlFilter('run', '')
  const selected = runParam || null
  const setSelected = (id: string | null) => setRunParam(id ?? '')
  // ?repository=<asset id> (the repository page's "Open in CI/CD" link). An
  // id the API would refuse is not sent; it shows the same empty list as an
  // id with no runs.
  const repository = list.filters.repository
  const repositoryValid = !repository || UUID_RE.test(repository)
  const { data, error, isLoading, mutate } = useCIRuns(
    {
      verdict,
      repositoryAssetId: repository || undefined,
      page: list.page,
      perPage: list.perPage,
    },
    { enabled: repositoryValid }
  )
  const { asset: repositoryAsset, isLoading: repositoryLoading } = useAsset(
    repository && repositoryValid ? repository : null
  )
  const { can } = usePermissions()
  const runsOnly = useCIRunsOnly()
  const canWrite = can(Permission.CIWrite)
  const runs = useMemo(() => (repositoryValid ? (data?.data ?? []) : []), [data, repositoryValid])
  const repositoryName =
    repositoryAsset?.name?.trim() || (runs[0]?.repository ? repositoryPath(runs[0].repository) : '')
  const repositoryChips = repository ? (
    <ContextFilterChips
      chips={[
        {
          param: 'repository',
          kind: t('scans.ci.col.repository', 'Repository'),
          icon: FolderGit2,
          fixedWidth: true,
          loading: repositoryValid && (repositoryLoading || isLoading) && !repositoryName,
          label: repositoryName || t('scans.ci.unknownRepository', 'Unknown repository'),
        },
      ]}
      onRemove={() => list.setFilter('repository', '')}
    />
  ) : undefined
  const columns = useMemo(
    () => runColumns(t, locale, runAttempts(runs)).filter((c) => !runsOnly || c.id !== 'actor'),
    [t, locale, runs, runsOnly]
  )
  const noneYet = !isLoading && !error && runs.length === 0 && !verdict && !repository

  return (
    <PageStack>
      {!embedded && (
        <PageHeader
          title={t('scans.ci.runsTitle', 'CI runs')}
          description={t(
            'scans.ci.runsDescription',
            'Runs of CI pipelines that sent results, each judged by the CI gate.'
          )}
        >
          <Button asChild variant="outline" size="sm">
            <Link href="/ci-cd?tab=connections">
              <Settings aria-hidden />
              {t('scans.ci.trustAndGateLink', 'CI/CD settings')}
            </Link>
          </Button>
        </PageHeader>
      )}

      {noneYet ? (
        canWrite ? (
          <EmptyState
            icon={Workflow}
            title={t('scans.ci.noRunsTitle', 'No CI runs yet')}
            description={t(
              'scans.ci.noRuns',
              'Add a CI trust configuration, then add the {product} CI scan to a pipeline.'
            )}
            // Embedded, the page header already holds "Connect a CI provider".
            action={embedded ? undefined : <CISetupEntry canWrite />}
          />
        ) : (
          <EmptyState
            icon={Workflow}
            title={t('scans.ci.noRunsScopedTitle', 'No CI runs you can see')}
            description={t(
              'scans.ci.noRunsScoped',
              'You see the runs of repositories you have access to. If a pull request check links here, ask an administrator for access to its repository.'
            )}
          />
        )
      ) : (
        <DataTable
          columns={columns}
          data={runs}
          isLoading={isLoading}
          errorState={
            error ? (
              <ErrorState
                title={t('scans.ci.runsTitle', 'CI runs')}
                error={error}
                onRetry={() => mutate()}
              />
            ) : undefined
          }
          manualPagination
          pageCount={data?.total_pages ?? 1}
          rowCount={data?.total ?? 0}
          pagination={list.pagination}
          onPaginationChange={list.setPagination}
          getRowId={(r) => r.id ?? ''}
          onRowClick={(r) => setSelected(r.id ?? null)}
          showSearch={false}
          paginationNoun={t('scans.ci.noun.runs', 'runs')}
          toolbarBelow={repositoryChips}
          emptyMessage={
            repository
              ? t('scans.ci.noRunsRepositoryTitle', 'No runs for this repository')
              : t('scans.ci.noRunsFilteredTitle', 'No runs with this verdict')
          }
          emptyDescription={
            repository
              ? t(
                  'scans.ci.noRunsRepository',
                  'Remove the repository filter to see the runs of every repository.'
                )
              : t(
                  'scans.ci.noRunsFiltered',
                  'Choose another verdict, or all verdicts, to see the other runs.'
                )
          }
          toolbarStart={
            <>
              {toolbarStart}
              <FilterSelect<Exclude<CIVerdictFilter, ''>>
                label={t('scans.ci.col.verdict', 'Verdict')}
                value={verdict}
                allLabel={t('scans.ci.verdict.all', 'All verdicts')}
                options={[
                  { value: 'fail', label: t('scans.ci.verdict.failed', 'Failed') },
                  { value: 'pass', label: t('scans.ci.verdict.passed', 'Passed') },
                  { value: 'none', label: t('scans.ci.verdict.none', 'No verdict') },
                ]}
                onChange={(v) => list.setFilter('verdict', asVerdict(v))}
              />
            </>
          }
        />
      )}

      {!runsOnly && <CIOverrides canOverride={can(Permission.CIOverride)} />}
      <CIRunSheet id={selected} onClose={() => setSelected(null)} />
    </PageStack>
  )
}

const DECORATION_LABEL: Record<string, string> = {
  pending: 'Waiting to post',
  posting: 'Posting',
  posted: 'Posted',
  skipped: 'Not posted',
  failed: 'Failed',
}

/** Rows a reason group shows before "Show more", and how many each press adds. */
export const REASONS_PAGE = 10

/** Reasons grouped by their type, in the order each type first appears. */
export function groupReasons(reasons: CIGateReason[]): { code: string; items: CIGateReason[] }[] {
  const groups = new Map<string, CIGateReason[]>()
  for (const r of reasons) {
    const code = r.code ?? ''
    const g = groups.get(code)
    if (g) g.push(r)
    else groups.set(code, [r])
  }
  return [...groups.entries()].map(([code, items]) => ({ code, items }))
}

function reasonLabel(code: string, t: ReturnType<typeof useTranslation>['t']): string {
  return REASON_LABEL[code] ? t(`scans.ci.reason.${code}`, REASON_LABEL[code]) : code
}

/** The reason's text, with the exception behind it for whoever may read its name. */
function withException(r: CIGateReason): string {
  return r.exception ? `${r.message} (${r.exception})` : (r.message ?? '')
}

/** A library's line: the library, how many vulnerabilities, and the version to move to. */
function libraryText(r: CIGateReason, t: ReturnType<typeof useTranslation>['t']) {
  const name = [r.package, r.package_version].filter(Boolean).join(' ')
  const count = reasonFindings(r)
  return {
    title:
      count > 1
        ? t(
            'scans.ci.runDetail.library',
            '{name}: {count, plural, one {1 vulnerability} other {# vulnerabilities}}',
            { name, count }
          )
        : r.title || name,
    fix: !r.fixed_version
      ? t('scans.ci.runDetail.libraryNoFix', 'The version that fixes it is not known')
      : r.fixed_count
        ? t(
            'scans.ci.runDetail.libraryFixSome',
            'Move to {version}, which fixes {fixed} of {count}',
            {
              version: r.fixed_version,
              fixed: r.fixed_count,
              count,
            }
          )
        : t('scans.ci.runDetail.libraryFix', 'Move to {version}', { version: r.fixed_version }),
  }
}

/**
 * One type of reason: its name and count, then one compact row per finding
 * (severity, title with the explanation in its tooltip, file:line, Open). A
 * run with hundreds of findings shows the first rows of each type, and "Show
 * more" adds a page at a time.
 */
function ReasonGroup({ code, items }: { code: string; items: CIGateReason[] }) {
  const { t } = useTranslation()
  const [limit, setLimit] = useState(REASONS_PAGE)
  const shown = items.slice(0, limit)
  const rest = items.length - shown.length
  const label = reasonLabel(code, t)
  return (
    <div className="space-y-1.5" data-testid="ci-reason-group">
      <h4 className="flex items-baseline gap-2 text-sm font-medium">
        <span className="min-w-0 break-words">{label}</span>
        <span className="text-muted-foreground tabular-nums">
          {items.reduce((n, r) => n + reasonFindings(r), 0)}
        </span>
      </h4>
      <ul className="divide-y rounded-md border" aria-label={label}>
        {shown.map((r, i) => {
          const library = r.package ? libraryText(r, t) : null
          const location = r.file ? `${r.file}${r.line ? `:${r.line}` : ''}` : ''
          return (
            <li
              key={`${r.code}-${r.fingerprint ?? i}`}
              className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-0.5 px-3 py-2 sm:grid-cols-[5.5rem_minmax(0,1fr)_minmax(0,16rem)_auto]"
              data-testid="ci-reason"
            >
              <span className="col-span-2 sm:col-span-1">
                {r.severity ? <SeverityBadge severity={r.severity} /> : null}
              </span>
              {library ? (
                <div className="min-w-0">
                  <TruncatedText
                    value={library.title}
                    detail={r.exception_short ? withException(r) : undefined}
                    className="block"
                  />
                  <span className="block text-xs text-muted-foreground">{library.fix}</span>
                </div>
              ) : (
                <TruncatedText
                  value={r.title || withException(r)}
                  detail={r.title ? withException(r) : undefined}
                  className="block"
                />
              )}
              {location ? (
                <TruncatedText
                  value={location}
                  middle={48}
                  label={t('scans.ci.runDetail.location', 'Location')}
                  className="order-last col-span-2 block font-mono text-xs text-muted-foreground sm:order-none sm:col-span-1"
                />
              ) : (
                <span className="hidden sm:block" />
              )}
              {r.finding_id ? (
                <Link
                  href={`/findings/${r.finding_id}`}
                  className="text-xs text-primary hover:underline"
                  aria-label={t('scans.ci.openFinding', 'Open finding')}
                >
                  {t('scans.ci.runDetail.open', 'Open')}
                </Link>
              ) : (
                <span />
              )}
            </li>
          )
        })}
      </ul>
      {(rest > 0 || limit > REASONS_PAGE) && (
        <div className="flex justify-end">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setLimit((l) => (rest > 0 ? l + REASONS_PAGE : REASONS_PAGE))}
          >
            {rest > 0
              ? t('scans.ci.runDetail.showMore', 'Show {count} more', {
                  count: Math.min(rest, REASONS_PAGE),
                })
              : t('scans.ci.runDetail.showFewer', 'Show fewer')}
          </Button>
        </div>
      )}
    </div>
  )
}

function ReasonList({ reasons, label }: { reasons: CIGateReason[]; label: string }) {
  const groups = useMemo(() => groupReasons(reasons), [reasons])
  return (
    <div className="space-y-4" role="group" aria-label={label}>
      {groups.map((g) => (
        <ReasonGroup key={g.code} code={g.code} items={g.items} />
      ))}
    </div>
  )
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  )
}

export function CIRunSheet({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canOverride = can(Permission.CIOverride)
  // Code-host connections are managed with scans:ci:write (Pull request feedback).
  const canConnect = can(Permission.CIWrite)
  const [overrideOpen, setOverrideOpen] = useState(false)
  const { data: run, error, mutate } = useCIRun(id)
  const v = run?.verdict_detail
  const reasons = v?.reasons ?? []
  const isInfo = (r: CIGateReason) => INFO_REASON_CODES.includes(r.code ?? '')
  const blocking = reasons.filter((r) => r.mode !== 'comment' && !isInfo(r))
  const commentOnly = reasons.filter((r) => r.mode === 'comment' && !isInfo(r))
  const notes = reasons.filter((r) => isInfo(r) && r.code !== 'not_shown')
  const notShown = notShownCounts(v)
  const findingsPath = safeHref(consolePath(v?.links?.findings))
  const codeHost =
    run?.decoration_state === 'skipped' ? missingCodeHost(run.decoration_detail) : null
  const counts = baselineCounts(v)
  const override = run?.override
  // A break-glass covers a commit the provider signed, and only a failed one
  // needs it; the API is the authority (permission and step-up).
  const offerOverride = run?.verdict === 'fail' && run.commit_verified && !!run.repository_asset_id
  const tools = (run?.tools ?? [])
    .map((tl) => (tl.version ? `${tl.name} ${tl.version}` : tl.name))
    .filter(Boolean)
    .join(', ')
  return (
    <Sheet open={!!id} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className={cn('w-full', DETAIL_SHEET_WIDTH.wide)}>
        <SheetHeader>
          <SheetTitle className="break-words">
            {run?.repository ?? t('scans.ci.run', 'CI run')}
          </SheetTitle>
          <SheetDescription>
            {run
              ? t('scans.ci.refAtCommit', '{ref} at {commit}', {
                  ref:
                    (runRef(run).kind === 'tag' ? `${t('scans.ci.tag', 'Tag')} ` : '') +
                    runRef(run).name +
                    (run.pull_request ? ` #${run.pull_request}` : ''),
                  commit: shortSHA(run.commit_sha),
                })
              : ''}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="p-0">
          {error && isNotFound(error) ? (
            <div className="p-4">
              <EmptyState
                icon={ShieldAlert}
                title={t('scans.ci.runNotFoundTitle', 'This run is not available to you')}
                description={t(
                  'scans.ci.runNotFound',
                  'The run does not exist, or its repository is not in your access. The comment on the pull or merge request lists what blocked it; ask an administrator for access to the repository to see the details here.'
                )}
              />
            </div>
          ) : error ? (
            <div className="p-4">
              <ErrorState title={t('scans.ci.theRun', 'the run')} error={error} />
            </div>
          ) : !run ? (
            <div className="space-y-2 p-4">
              <Skeleton className="h-6 w-1/2" />
              <Skeleton className="h-24 w-full" />
            </div>
          ) : (
            <div className="space-y-5 p-4 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <VerdictBadge
                  verdict={run.verdict}
                  wouldFail={run.would_fail ?? v?.would_fail}
                  status={run.status}
                />
                {v?.policy?.source && (
                  <span className="text-muted-foreground">
                    {t('scans.ci.policySource', 'policy: {source}', {
                      source: t(`scans.ci.policySourceName.${v.policy.source}`, v.policy.source),
                    })}
                  </span>
                )}
                {run.pipeline_url && (
                  <SafeExternalLink
                    href={run.pipeline_url}
                    urlOptions={{ allowRelative: false }}
                    className="inline-flex items-center gap-1 text-primary underline-offset-4 hover:underline"
                  >
                    {t('scans.ci.pipeline', 'Pipeline')}{' '}
                    <ExternalLink className="size-3.5" aria-hidden />
                  </SafeExternalLink>
                )}
                {findingsPath && (
                  <Link href={findingsPath} className="text-primary hover:underline">
                    {t('scans.ci.runFindings', "View the run's findings")}
                  </Link>
                )}
              </div>

              {v?.summary && (
                <p className="text-muted-foreground">
                  {t(
                    'scans.ci.verdictSummary',
                    '{evaluated} findings judged: {new} new, {pre} already on {branch}, {accepted} accepted, {blocking} blocking.',
                    {
                      evaluated: v.summary.evaluated ?? 0,
                      new: v.summary.new ?? 0,
                      pre: v.summary.pre_existing ?? 0,
                      branch:
                        v.baseline?.branch || t('scans.ci.theDefaultBranch', 'the default branch'),
                      accepted: v.summary.accepted ?? 0,
                      blocking: v.summary.blocking ?? 0,
                    }
                  )}
                  {(v.summary.monitored ?? 0) > 0 &&
                    ' ' +
                      t(
                        'scans.ci.runDetail.monitored',
                        '{count} more in monitor mode (recorded, not listed).',
                        { count: v.summary.monitored ?? 0 }
                      )}
                </p>
              )}

              {override && (
                <Alert data-testid="ci-run-override">
                  <ShieldAlert className="size-4" aria-hidden />
                  <AlertTitle>
                    {t('scans.ci.runDetail.overrideTitle', 'Passed through a break-glass override')}
                  </AlertTitle>
                  <AlertDescription>
                    <p className="break-words">
                      {override.reason
                        ? t('scans.ci.runDetail.overrideBody', '{who}: {reason}', {
                            who:
                              override.created_by ||
                              t('scans.ci.breakGlass.anAdmin', 'an administrator'),
                            reason: override.reason,
                          })
                        : t(
                            'scans.ci.runDetail.overrideByAdmin',
                            'A break-glass by an administrator let this commit pass.'
                          )}
                    </p>
                    {override.expires_at && (
                      <p className="text-xs">
                        {t('scans.ci.runDetail.overrideExpires', 'Expires')}{' '}
                        <RelativeTime date={override.expires_at} />
                      </p>
                    )}
                  </AlertDescription>
                </Alert>
              )}

              {v?.baseline?.established && (
                <Alert data-testid="ci-run-baseline-established">
                  <ShieldCheck className="size-4" aria-hidden />
                  <AlertTitle className="line-clamp-none">
                    {t(
                      'scans.ci.runDetail.baselineEstablished',
                      'First run: {count} existing findings recorded as the baseline',
                      { count: v.summary?.pre_existing ?? 0 }
                    )}
                  </AlertTitle>
                  <AlertDescription>
                    {t(
                      'scans.ci.runDetail.baselineEstablishedBody',
                      'They do not block pipelines; new findings do. Manage the baseline in the pipeline’s Settings tab.'
                    )}
                  </AlertDescription>
                </Alert>
              )}

              {/* The default branch note already says why nothing closes. */}
              {!(
                run.close_refusal === 'no_one_default_branch' &&
                notes.some((r) => r.code === 'closing_off')
              ) && <CICloseRefusal reason={run.close_refusal} />}

              {counts && (
                <p className="font-medium" data-testid="ci-run-baseline-counts">
                  {t(
                    'scans.ci.runDetail.baselineCounts',
                    '{baseline} baseline (not blocking), {new} new',
                    {
                      baseline: counts.baseline,
                      new: counts.fresh,
                    }
                  )}
                  {v?.baseline?.due_at && (
                    <span className="ms-1 font-normal text-muted-foreground">
                      {t('scans.ci.runDetail.baselineDue', ', baseline blocks again from {date}', {
                        date: formatDate(new Date(v.baseline.due_at)),
                      })}
                    </span>
                  )}
                </p>
              )}

              {blocking.length > 0 && (
                <section className="space-y-2">
                  <h3 className="font-medium">{t('scans.ci.runDetail.blocking', 'Blocking')}</h3>
                  <ReasonList
                    reasons={blocking}
                    label={t('scans.ci.runDetail.blocking', 'Blocking')}
                  />
                </section>
              )}
              {commentOnly.length > 0 && (
                <section className="space-y-2">
                  <h3 className="font-medium">
                    {t('scans.ci.runDetail.commentOnly', 'Comment only (does not block)')}
                  </h3>
                  <ReasonList
                    reasons={commentOnly}
                    label={t('scans.ci.runDetail.commentOnly', 'Comment only (does not block)')}
                  />
                </section>
              )}

              {notShown.total > 0 && (
                <p data-testid="ci-run-not-shown">
                  {notShown.blocking > 0
                    ? t(
                        'scans.ci.runDetail.notShownBlocking',
                        '{count, plural, one {1 more finding is} other {# more findings are}} not shown here, {blocking} of them blocking.',
                        { count: notShown.total, blocking: notShown.blocking }
                      )
                    : t(
                        'scans.ci.runDetail.notShown',
                        '{count, plural, one {1 more finding is} other {# more findings are}} not shown here.',
                        { count: notShown.total }
                      )}{' '}
                  {findingsPath && (
                    <Link href={findingsPath} className="text-primary hover:underline">
                      {t('scans.ci.runDetail.seeAll', 'See them all')}
                    </Link>
                  )}
                </p>
              )}

              {notes.length > 0 && (
                <section className="space-y-2">
                  <h3 className="font-medium">{t('scans.ci.runDetail.notes', 'Notes')}</h3>
                  <ReasonList reasons={notes} label={t('scans.ci.runDetail.notes', 'Notes')} />
                </section>
              )}

              {offerOverride && canOverride && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setOverrideOpen(true)}
                  data-testid="ci-run-break-glass"
                >
                  <ShieldAlert className="size-4" aria-hidden />{' '}
                  {t('scans.ci.runDetail.breakGlass', 'Break-glass this commit')}
                </Button>
              )}

              <section className="space-y-2" aria-labelledby="ci-run-details">
                <h3 id="ci-run-details" className="font-medium">
                  {t('scans.ci.runDetail.details', 'Details')}
                </h3>
                <dl className="grid grid-cols-[minmax(6rem,8rem)_1fr] gap-x-3 gap-y-1">
                  <Row label={t('scans.ci.col.provider', 'Provider')}>
                    {PROVIDER_LABEL[run.provider ?? ''] ?? run.provider}
                  </Row>
                  <Row label={t('scans.ci.col.event', 'Event')}>{run.event}</Row>
                  {run.actor && <Row label={t('scans.ci.col.actor', 'Actor')}>{run.actor}</Row>}
                  <Row label={t('scans.ci.col.defaultBranch', 'Default branch')}>
                    {run.default_branch}
                  </Row>
                  {run.environment && (
                    <Row label={t('scans.ci.col.environment', 'Environment')}>
                      {run.environment}
                    </Row>
                  )}
                  <Row label={t('scans.ci.runDetail.commit', 'Commit')}>
                    <span className="font-mono">{shortSHA(run.commit_sha)}</span>{' '}
                    <span className="text-muted-foreground">
                      {run.commit_verified
                        ? t('scans.ci.runDetail.commitVerified', '(signed by the CI provider)')
                        : t('scans.ci.runDetail.commitReported', '(reported by the job)')}
                    </span>
                  </Row>
                  <Row label={t('scans.ci.col.reports', 'Reports')}>{run.reports_count ?? 0}</Row>
                  {tools && <Row label={t('scans.ci.runDetail.tools', 'Tools')}>{tools}</Row>}
                  {run.scan_failures != null && (
                    <Row label={t('scans.ci.runDetail.scanFailures', 'Scan failures')}>
                      <span className={run.scan_failures > 0 ? 'text-destructive' : undefined}>
                        {run.scan_failures}
                      </span>
                      <HealthLines lines={runScanLines(run, t)} testId="ci-run-scan-problems" />
                    </Row>
                  )}
                  {v?.repo_file && (
                    <Row label={t('scans.ci.runDetail.repoFile', '.openctem.yml')}>
                      {v.repo_file === 'applied'
                        ? t('scans.ci.runDetail.repoFileApplied', 'Applied (tightened the policy)')
                        : t(
                            'scans.ci.runDetail.repoFileIgnored',
                            'Ignored (not allowed by policy)'
                          )}
                    </Row>
                  )}
                  {run.evaluated_at && (
                    <Row label={t('scans.ci.runDetail.evaluated', 'Judged')}>
                      <RelativeTime date={run.evaluated_at} />
                    </Row>
                  )}
                  {run.decoration_state && (
                    <Row label={t('scans.ci.runDetail.decoration', 'Check and comment')}>
                      <span data-testid="ci-run-decoration">
                        <Badge
                          variant={run.decoration_state === 'failed' ? 'destructive' : 'outline'}
                        >
                          {t(
                            `scans.ci.decoration.${run.decoration_state}`,
                            DECORATION_LABEL[run.decoration_state] ?? run.decoration_state
                          )}
                        </Badge>
                        {run.decoration_detail && (
                          <span className="ml-2 text-muted-foreground">
                            {run.decoration_detail}
                          </span>
                        )}
                        {codeHost && canConnect && (
                          <Button
                            asChild
                            size="sm"
                            variant="outline"
                            className="mt-1.5 flex w-fit"
                            data-testid="ci-run-connect-host"
                          >
                            <Link href="/ci-cd?tab=feedback">
                              <Plug className="size-3.5" aria-hidden />
                              {codeHost === 'gitlab'
                                ? t('scans.ci.runDetail.connectGitLab', 'Connect GitLab')
                                : t('scans.ci.runDetail.installGitHub', 'Install the GitHub App')}
                            </Link>
                          </Button>
                        )}
                        {codeHost && !canConnect && (
                          <span className="mt-1 block text-xs text-muted-foreground">
                            {t(
                              'scans.ci.runDetail.askConnect',
                              'An administrator can connect the code host under CI/CD Settings, Pull request feedback.'
                            )}
                          </span>
                        )}
                      </span>
                    </Row>
                  )}
                </dl>
              </section>
            </div>
          )}
        </SheetBody>
      </SheetContent>
      {run && offerOverride && canOverride && (
        <CIOverrideDialog
          open={overrideOpen}
          onOpenChange={setOverrideOpen}
          initialAssetId={run.repository_asset_id ?? ''}
          initialSha={run.commit_sha ?? ''}
          onCreated={() => void mutate?.()}
        />
      )}
    </Sheet>
  )
}
