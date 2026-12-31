'use client'

/**
 * The CI/CD integration page (api RFC-051 §10), also the Sensors page's
 * Runner mode: CI pipelines, one per
 * workflow file of each repository, and their runs. A pipeline is fresh or
 * stale against its own cadence and never offline; archived, retired, revoked
 * and never-run pipelines are hidden until "Show inactive" (nothing is
 * deleted). The Coverage view lists repositories by capability. "Has
 * overrides" (?overrides=1) lists the pipelines whose repository has its own
 * gate settings.
 */

import { useEffect, useMemo, useState } from 'react'
import { Workflow } from 'lucide-react'
import type { ColumnDef } from '@tanstack/react-table'
import {
  DataTable,
  EmptyState,
  ErrorState,
  MetricStrip,
  RelativeTime,
  PageStack,
  StackedCell,
  type MetricStripItem,
} from '@/features/shared'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { FilterToggle } from '@/features/shared/components/filter-toggle'
import { ProviderIcon } from '@/features/scm-connections'
import { useUrlFilter, useUrlFilterList } from '@/hooks/use-url-param'
import { useListParams } from '@/hooks/use-list-params'
import { useSearchQuery } from '@/hooks/use-search-query'
import { cn } from '@/lib/utils'

import { useCIPipelines } from '../api/use-ci'
import { PROVIDER_LABEL } from '../lib/ci'
import {
  INACTIVE_PIPELINE_STATUSES,
  isPipelineStatus,
  repositoryPath,
  workflowFile,
} from '../lib/pipeline'
import type { CIPipeline, CIPipelineStatus } from '../types'
import { GateLabel, PipelineStatusBadge } from './ci-pipeline-cells'
import { healthReasonSummary } from '../lib/scan-health'
import { CIPipelineSheet } from './ci-pipeline-sheet'
import { CICoverageView } from './ci-coverage-view'
import { CIRunsView } from './ci-runs-view'
import { CIRefusalNotice } from './ci-refusals'
import { Permission, usePermissions } from '@/lib/permissions'
import { useTranslation } from '@/context/i18n-provider'

type RunnerView = 'pipelines' | 'runs' | 'coverage'

const QUICK = {
  fresh: ['fresh', 'running'] as CIPipelineStatus[],
  failing: ['failing'] as CIPipelineStatus[],
  attention: ['degraded', 'stale'] as CIPipelineStatus[],
}

function sameSet(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x) => b.includes(x))
}

type TFn = ReturnType<typeof useTranslation>['t']

export function pipelineColumns(t: TFn): ColumnDef<CIPipeline>[] {
  return [
    {
      id: 'repository',
      header: t('scans.ci.col.repository', 'Repository'),
      cell: ({ row }) => {
        const p = row.original
        return (
          <div className={cn('flex min-w-0 items-center gap-2', p.inactive && 'opacity-60')}>
            <span
              className="shrink-0 text-muted-foreground"
              title={PROVIDER_LABEL[p.provider ?? '']}
            >
              <ProviderIcon provider={p.provider ?? ''} />
              <span className="sr-only">{PROVIDER_LABEL[p.provider ?? ''] ?? p.provider}</span>
            </span>
            <StackedCell
              truncate
              primary={repositoryPath(p.repository)}
              secondary={p.workflow_name || workflowFile(p.workflow_path)}
            />
          </div>
        )
      },
    },
    {
      id: 'status',
      header: t('scans.ci.col.status', 'Status'),
      meta: { kind: 'status' },
      cell: ({ row }) => (
        <PipelineStatusBadge
          status={row.original.status}
          defaultUnjudged={row.original.gate === 'none'}
          detail={healthReasonSummary(row.original.status, row.original.health_reasons, t)}
          className={cn(row.original.inactive && 'opacity-60')}
        />
      ),
    },
    {
      id: 'last_run',
      header: t('scans.ci.col.lastRun', 'Last run'),
      meta: { kind: 'datetime-recent' },
      cell: ({ row }) => (
        <RelativeTime
          date={row.original.last_run_at}
          className={cn(row.original.inactive && 'opacity-60')}
        />
      ),
    },
    {
      id: 'gate',
      header: t('scans.ci.col.defaultGate', 'Default-branch gate'),
      cell: ({ row }) => <GateLabel gate={row.original.gate} other={row.original.other_gate} />,
    },
  ]
}

export function CIPipelinesPanel() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canWrite = can(Permission.CIWrite)
  const [viewParam] = useUrlFilter('view', '')
  const [repositoryParam] = useUrlFilter('repository', '')
  const view: RunnerView =
    viewParam === 'runs' || viewParam === 'coverage'
      ? viewParam
      : !viewParam && repositoryParam
        ? 'runs'
        : 'pipelines'
  const [q, setQ] = useUrlFilter('q', '')
  // The box types at once; the request and the URL follow 300 ms later (each
  // request makes the server assess every pipeline of the tenant).
  const [searchText, setSearchText] = useState(q)
  const debouncedSearch = useSearchQuery(searchText).term
  const [statusParam, setStatusParam] = useUrlFilterList('pipeline_status')
  const [inactiveParam, setInactiveParam] = useUrlFilter('inactive', '')
  const [overridesParam, setOverridesParam] = useUrlFilter('overrides', '')
  const hasOverrides = overridesParam === '1'
  const [openId, setOpenId] = useUrlFilter('pipeline', '')
  const { pagination, setPagination, setPage } = useListParams()

  useEffect(() => {
    if (debouncedSearch !== q) {
      setQ(debouncedSearch)
      setPage(1)
    }
    // Only a settled search writes the URL; q itself must not re-trigger it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debouncedSearch])

  const columns = useMemo(() => pipelineColumns(t), [t])
  const statuses = useMemo(() => statusParam.filter(isPipelineStatus), [statusParam])
  const includeInactive = inactiveParam === '1'
  const { data, error, isLoading, mutate } = useCIPipelines(
    {
      status: statuses,
      includeInactive,
      hasPolicyOverride: hasOverrides,
      search: q,
      page: pagination.pageIndex + 1,
      perPage: pagination.pageSize,
    },
    { enabled: view === 'pipelines' }
  )
  const counts = data?.counts ?? {}
  const n = (s: CIPipelineStatus) => counts[s] ?? 0
  const failingElsewhere = data?.failing_elsewhere ?? 0
  const inactive = INACTIVE_PIPELINE_STATUSES.reduce((sum, s) => sum + n(s), 0)
  const active = Object.values(counts).reduce((a, b) => a + b, 0) - inactive

  const toggleStatuses = (next: CIPipelineStatus[]) => {
    setStatusParam(sameSet(statuses, next) ? [] : next)
    setPage(1)
  }
  // Inactive pipelines are listed with the active ones; a status list would
  // narrow the answer first, so turning Inactive on drops it.
  const setInactive = (on: boolean) => {
    setInactiveParam(on ? '1' : '')
    if (on) setStatusParam([])
    setPage(1)
  }
  const clearFilters = () => {
    setStatusParam([])
    setInactiveParam('')
    setOverridesParam('')
    setPage(1)
  }
  const metrics: MetricStripItem[] = [
    {
      key: 'pipelines',
      label: t('scans.ci.metric.pipelines', 'CI pipelines'),
      value: active,
      hint: t('scans.ci.metric.active', 'active'),
      onClick: clearFilters,
      active: statuses.length === 0 && !includeInactive && !hasOverrides,
      isDefault: true,
    },
    {
      key: 'fresh',
      label: t('scans.ci.metric.fresh', 'Fresh'),
      value: n('fresh') + n('running'),
      onClick: () => toggleStatuses(QUICK.fresh),
      active: sameSet(statuses, QUICK.fresh),
      hint: t('scans.ci.metric.ofTotal', 'of {total}', { total: active }),
      detail:
        n('running') > 0
          ? t('scans.ci.metric.runningNow', '{count} running now', { count: n('running') })
          : t('scans.ci.metric.withinCadence', 'ran within their cadence'),
    },
    {
      key: 'failing',
      label: t('scans.ci.metric.failing', 'Failing gate'),
      value: n('failing'),
      tone: 'danger',
      // The figure is the default branch's; rows that fail elsewhere are named.
      detail:
        failingElsewhere > 0
          ? t(
              'scans.ci.metric.failingElsewhere',
              '{count, plural, one {1 fails on another branch} other {# fail on other branches}}',
              { count: failingElsewhere }
            )
          : t(
              'scans.ci.metric.failingDetail',
              '{count, plural, =0 {no default-branch run failing} other {last default-branch run failed}}',
              { count: n('failing') }
            ),
      onClick: () => toggleStatuses(QUICK.failing),
      active: sameSet(statuses, QUICK.failing),
    },
    {
      key: 'attention',
      label: t('scans.ci.metric.attention', 'Stale or degraded'),
      value: n('stale') + n('degraded'),
      tone: 'warning',
      detail: t('scans.ci.metric.attentionDetail', '{stale} stale, {degraded} degraded', {
        stale: n('stale'),
        degraded: n('degraded'),
      }),
      onClick: () => toggleStatuses(QUICK.attention),
      active: sameSet(statuses, QUICK.attention),
    },
  ]

  if (view === 'coverage') {
    return <CICoverageView />
  }

  if (view === 'runs') {
    return <CIRunsView embedded />
  }

  const empty = !isLoading && !error && active + inactive === 0 && !q && !hasOverrides
  return (
    <PageStack>
      <CIRefusalNotice canWrite={canWrite} />
      {!empty && (
        <MetricStrip
          loading={isLoading && !data}
          error={error && !data ? error : undefined}
          items={metrics}
        />
      )}
      {error ? (
        <ErrorState
          title={t('scans.ci.metric.pipelines', 'CI pipelines')}
          error={error}
          onRetry={() => mutate()}
        />
      ) : empty ? (
        <>
          <EmptyState
            icon={Workflow}
            title={
              canWrite
                ? t('scans.ci.noPipelinesTitle', 'No CI pipelines yet')
                : t('scans.ci.noPipelinesScopedTitle', 'No CI pipelines you can see')
            }
            description={
              canWrite
                ? t(
                    'scans.ci.noPipelines',
                    'A pipeline appears after its first run. Add a CI trust configuration, then add the {product} CI scan to a pipeline.'
                  )
                : t(
                    'scans.ci.noPipelinesScoped',
                    'A pipeline appears after its first run, and you see the pipelines of repositories you have access to. Ask an administrator to connect a pipeline or to give you access to a repository.'
                  )
            }
            // The trust configuration the text names is on the Connections tab.
            action={
              canWrite ? (
                <Button asChild variant="outline" size="sm">
                  <Link href="/ci-cd?tab=connections">
                    {t('scans.ci.openConnections', 'Open connections')}
                  </Link>
                </Button>
              ) : undefined
            }
          />
        </>
      ) : (
        <DataTable
          columns={columns}
          data={data?.data ?? []}
          isLoading={isLoading}
          manualPagination
          pageCount={data?.total_pages ?? 1}
          rowCount={data?.total ?? 0}
          pagination={pagination}
          onPaginationChange={setPagination}
          getRowId={(p) => p.id ?? ''}
          onRowClick={(p) => setOpenId(p.id ?? '')}
          showSearch={false}
          paginationNoun={t('scans.ci.noun.pipelines', 'pipelines')}
          // What hides the rows is one press away: the hint's own button.
          emptyState={
            <EmptyState
              card={false}
              icon={Workflow}
              title={t('scans.ci.noPipelineMatches', 'No pipeline matches')}
              description={
                hasOverrides
                  ? t(
                      'scans.ci.noOverrides',
                      'No repository you can see overrides the gate settings.'
                    )
                  : !includeInactive
                    ? t('scans.ci.inactiveHidden', 'Inactive pipelines are hidden.')
                    : q
                      ? t('common.table.adjustSearch', 'Try adjusting your search or filters')
                      : undefined
              }
              action={
                hasOverrides ? (
                  <Button variant="outline" size="sm" onClick={clearFilters}>
                    {t('common.table.clearFilters', 'Clear filters')}
                  </Button>
                ) : includeInactive ? undefined : (
                  <Button variant="outline" size="sm" onClick={() => setInactive(true)}>
                    {t('scans.ci.showInactive', 'Show inactive')}
                  </Button>
                )
              }
            />
          }
          search={{
            value: searchText,
            onChange: setSearchText,
            placeholder: t('scans.ci.searchPipelines', 'Search repository or workflow…'),
            label: t('scans.ci.searchPipelinesLabel', 'Search CI pipelines'),
          }}
          // On/off filters are filter tokens after the search (a phone holds
          // them in the Filters sheet), never switches beside the search.
          toolbarStart={
            <>
              <FilterToggle
                label={t('scans.ci.hasOverrides', 'Has overrides')}
                pressed={hasOverrides}
                onPressedChange={(on) => {
                  setOverridesParam(on ? '1' : '')
                  setPage(1)
                }}
              />
              <FilterToggle
                label={
                  inactive > 0
                    ? t('scans.ci.showInactiveCount', 'Show inactive ({count})', {
                        count: inactive,
                      })
                    : t('scans.ci.showInactive', 'Show inactive')
                }
                pressed={includeInactive}
                onPressedChange={setInactive}
              />
            </>
          }
        />
      )}
      <CIPipelineSheet id={openId || null} onClose={() => setOpenId('')} />
    </PageStack>
  )
}
