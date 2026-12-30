'use client'

/**
 * A run's "Run log" tab: what each task sent to each host, when, and the
 * address its traffic left from, to answer somebody who sees the traffic.
 * It never reads as "nothing was sent" when tasks have no full run log.
 */

import { useMemo, useState } from 'react'
import useSWR from 'swr'
import type { ColumnDef } from '@tanstack/react-table'
import { CircleAlert, ScrollText } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  DetailCallout,
  DetailDisclosure,
  DetailSection,
  DetailSections,
  EmptyState,
  ErrorState,
} from '@/features/shared'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { get } from '@/lib/api/client'
import { scanRunEndpoints } from '@/lib/api/endpoints'
import type { RunLog, RunLogHost, RunLogTask } from '@/lib/api/generated'
import { formatNumber } from '@/lib/app-locale'
import { DEFAULT_TABLE_PAGE_SIZE } from '@/lib/page-size-options'
import { toDisplayText } from '@/lib/untrusted-text'
import { NamesHidden } from './names-hidden'
import {
  LogCount,
  LOG_TIME_SIZE,
  LogLeftFrom,
  LogSensor,
  LogTime,
  LogTimeZone,
  LogTool,
} from './run-log-cells'

const STATUS_CLASSES = ['2xx', '3xx', '4xx', '5xx', 'error'] as const

/** A host's responses by class; classes it never answered with are left out. */
function Responses({ status }: { status: RunLogHost['status'] }) {
  const { t } = useTranslation()
  const shown = STATUS_CLASSES.filter((c) => (status?.[c] ?? 0) > 0)
  if (shown.length === 0) return <EmptyCell title={t('scans.runLog.noResponses')} />
  return (
    <span className="flex gap-3 whitespace-nowrap tabular-nums">
      {shown.map((c) => (
        <span key={c}>
          <span className="text-muted-foreground">
            {c === 'error' ? t('scans.runLog.noAnswer') : c}
          </span>{' '}
          {formatNumber(status?.[c])}
        </span>
      ))}
    </span>
  )
}

export function RunLogTab({ runId, refreshInterval }: { runId: string; refreshInterval?: number }) {
  const { t } = useTranslation()
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: DEFAULT_TABLE_PAGE_SIZE })
  const { data, error, isLoading, isValidating, mutate } = useSWR<RunLog>(
    scanRunEndpoints.log(runId, pagination.pageSize, pagination.pageIndex * pagination.pageSize),
    (url: string) => get<RunLog>(url),
    { revalidateOnFocus: false, keepPreviousData: true, refreshInterval }
  )
  const tasks = useMemo(() => data?.tasks ?? [], [data])
  const byId = useMemo(() => new Map(tasks.map((x) => [x.task_id, x])), [tasks])

  const hostColumns = useMemo<ColumnDef<RunLogHost>[]>(
    () => [
      {
        id: 'host',
        header: t('scans.runLog.col.host'),
        meta: { kind: 'asset', pin: 'start', label: t('scans.runLog.col.host') },
        cell: ({ row }) => {
          const host = toDisplayText(row.original.host, 253)
          return (
            <span className="block truncate font-medium" title={host}>
              {host}
            </span>
          )
        },
      },
      {
        id: 'addresses',
        header: t('scans.runLog.col.addresses'),
        meta: { kind: 'text', label: t('scans.runLog.col.addresses'), dropOrder: 3 },
        cell: ({ row }) => {
          const list = (row.original.addresses ?? []).join(', ')
          return list ? (
            <span className="block truncate font-mono text-xs" title={list}>
              {list}
            </span>
          ) : (
            <EmptyCell title={t('common.notRecorded', 'Not recorded')} />
          )
        },
      },
      {
        id: 'first',
        header: t('scans.runLog.col.first'),
        meta: {
          kind: 'text',
          label: t('scans.runLog.col.first'),
          ...LOG_TIME_SIZE,
          cardFigure: true,
        },
        cell: ({ row }) => <LogTime value={row.original.first_at} />,
      },
      {
        id: 'last',
        header: t('scans.runLog.col.last'),
        meta: {
          kind: 'text',
          label: t('scans.runLog.col.last'),
          ...LOG_TIME_SIZE,
          cardFigure: true,
        },
        cell: ({ row }) => <LogTime value={row.original.last_at} />,
      },
      {
        id: 'requests',
        header: t('scans.runLog.col.requests'),
        meta: { kind: 'number', label: t('scans.runLog.col.requests') },
        cell: ({ row }) => <LogCount value={row.original.requests} />,
      },
      {
        id: 'responses',
        header: t('scans.runLog.col.responses'),
        meta: { kind: 'text', label: t('scans.runLog.col.responses'), dropOrder: 1 },
        cell: ({ row }) => <Responses status={row.original.status} />,
      },
      {
        id: 'tool',
        header: t('scans.runLog.col.tool'),
        meta: { kind: 'text', label: t('scans.runLog.col.tool'), dropOrder: 2 },
        cell: ({ row }) => <LogTool task={byId.get(row.original.task_id) ?? { tool: '' }} />,
      },
    ],
    [byId, t]
  )

  const taskColumns = useMemo<ColumnDef<RunLogTask>[]>(
    () => [
      {
        id: 'tool',
        header: t('scans.runLog.col.tool'),
        meta: { kind: 'name', label: t('scans.runLog.col.tool') },
        cell: ({ row }) => <LogTool task={row.original} />,
      },
      {
        id: 'sensor',
        header: t('scans.runLog.col.sensor'),
        meta: { kind: 'text', label: t('scans.runLog.col.sensor') },
        cell: ({ row }) => <LogSensor task={row.original} />,
      },
      {
        id: 'from',
        header: t('scans.runLog.col.leftFrom'),
        meta: { kind: 'text', label: t('scans.runLog.col.leftFrom'), cardFigure: true },
        cell: ({ row }) => <LogLeftFrom task={row.original} />,
      },
      {
        id: 'hosts',
        header: t('scans.runLog.col.hosts'),
        meta: { kind: 'number', label: t('scans.runLog.col.hosts'), dropOrder: 2 },
        cell: ({ row }) => <LogCount value={row.original.hosts_total} />,
      },
      {
        id: 'started',
        header: t('scans.runLog.col.started'),
        meta: {
          kind: 'text',
          label: t('scans.runLog.col.started'),
          ...LOG_TIME_SIZE,
          cardFigure: true,
        },
        cell: ({ row }) => <LogTime value={row.original.started_at} />,
      },
      {
        id: 'ended',
        header: t('scans.runLog.col.ended'),
        meta: { kind: 'text', label: t('scans.runLog.col.ended'), ...LOG_TIME_SIZE, dropOrder: 1 },
        cell: ({ row }) => <LogTime value={row.original.completed_at} />,
      },
    ],
    [t]
  )

  if (error && !data) {
    return (
      <ErrorState title={t('scans.runLog.title')} error={error} onRetry={() => void mutate()} />
    )
  }
  const missing = data?.unrecorded_tasks ?? 0
  if (data && tasks.length === 0) {
    return missing > 0 ? (
      <EmptyState
        icon={ScrollText}
        title={t('common.notRecorded', 'Not recorded')}
        description={t('scans.runLog.notRecordedWhy')}
      />
    ) : (
      <EmptyState
        icon={ScrollText}
        title={t('scans.runLog.nothingSent')}
        description={t('scans.runLog.nothingSentWhy')}
      />
    )
  }
  const withChecks = tasks.filter((x) => (x.checks_total ?? 0) > 0 || (x.checks_not_sent ?? 0) > 0)
  const starts = tasks.map((x) => x.started_at ?? x.completed_at).filter(Boolean) as string[]
  const ends = tasks.map((x) => x.completed_at).filter(Boolean) as string[]
  return (
    <div className="space-y-5" data-testid="run-log">
      {missing > 0 && (
        <DetailCallout
          tone="warning"
          icon={CircleAlert}
          title={t('scans.runLog.missingTasks', undefined, { count: missing })}
        >
          {t('scans.runLog.notRecordedWhy')}
        </DetailCallout>
      )}
      <LogTimeZone from={starts.sort()[0]} to={ends.sort().at(-1)} />
      <DetailSections>
        <DetailSection title={t('scans.runLog.hosts')} count={data?.hosts_total}>
          <NamesHidden count={data?.names_hidden} />
          <DataTable
            columns={hostColumns}
            data={data?.hosts ?? []}
            caption={t('scans.runLog.hosts')}
            isLoading={isLoading}
            isRefreshing={isValidating && !!data}
            manualPagination
            pageCount={Math.max(1, Math.ceil((data?.hosts_total ?? 0) / pagination.pageSize))}
            rowCount={data?.hosts_total ?? 0}
            pagination={pagination}
            onPaginationChange={setPagination}
            getRowId={(h) => `${h.task_id} ${h.host}`}
            showSearch={false}
            stickyHeader={false}
            paginationNoun={t('scans.runLog.hostsNoun')}
            emptyState={<EmptyState card={false} title={t('scans.runLog.noHosts')} />}
          />
        </DetailSection>
        <DetailSection title={t('scans.runDetail.tasks')} count={tasks.length || undefined}>
          <DataTable
            columns={taskColumns}
            data={tasks}
            caption={t('scans.runDetail.tasks')}
            isLoading={isLoading}
            getRowId={(x) => x.task_id ?? ''}
            showSearch={false}
            stickyHeader={false}
            showPagination={tasks.length > DEFAULT_TABLE_PAGE_SIZE}
          />
        </DetailSection>
        {withChecks.length > 0 && (
          <DetailSection title={t('scans.runLog.checks')}>
            <div className="space-y-2">
              {withChecks.map((x) => (
                <div key={x.task_id}>
                  <DetailDisclosure
                    summary={
                      <span className="inline-flex items-center gap-3">
                        <LogTool task={x} />
                        <span>
                          {t('scans.runLog.checksCount', undefined, { count: x.checks_total ?? 0 })}
                        </span>
                      </span>
                    }
                  >
                    <p className="mt-2 max-h-64 overflow-y-auto rounded-md border p-3 font-mono text-xs break-words">
                      {(x.checks ?? []).map((c) => toDisplayText(c, 128)).join(', ')}
                    </p>
                    {(x.checks_total ?? 0) > (x.checks?.length ?? 0) && (
                      <p className="mt-1 text-meta text-muted-foreground">
                        {t('scans.runLog.checksCut', undefined, { count: x.checks?.length ?? 0 })}
                      </p>
                    )}
                  </DetailDisclosure>
                  {(x.checks_not_sent ?? 0) > 0 && (
                    <p className="mt-1 text-meta text-muted-foreground">
                      {t('scans.runLog.checksNotSent', undefined, {
                        count: x.checks_not_sent ?? 0,
                      })}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </DetailSection>
        )}
      </DetailSections>
    </div>
  )
}
