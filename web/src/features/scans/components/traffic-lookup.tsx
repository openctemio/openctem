'use client'

/**
 * Scans > Was this us?: somebody sees traffic to a host, or from an address,
 * and asks whether it was our scan. The server answers yes, likely,
 * no or not recorded; "no" only when every task of the time span is fully recorded.
 */

import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { useRouter } from 'next/navigation'
import useSWR from 'swr'
import type { ColumnDef } from '@tanstack/react-table'
import { CircleAlert, CircleCheck, CircleSlash, Hourglass, Search } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { PageLead } from '@/features/shared/components/page-lead'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { DataTable, DetailCallout, EmptyState, ErrorState, PageStack } from '@/features/shared'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { useUrlParams, pushUrlSearch } from '@/hooks/use-url-param'
import { get } from '@/lib/api/client'
import { scanRunEndpoints } from '@/lib/api/endpoints'
import type { RunLogLookup, RunLogMatch } from '@/lib/api/generated'
import { DEFAULT_TABLE_PAGE_SIZE } from '@/lib/page-size-options'
import { toDisplayText } from '@/lib/untrusted-text'
import { runHref } from '../lib/run-display'
import {
  askWhileLookupsRun,
  defaultLookupSpan,
  fromLocalField,
  lookupSpanProblem,
  lookupSubject,
  lookupsRunningWait,
  toLocalField,
} from '../lib/run-log'
import {
  LogCount,
  LOG_TIME_SIZE,
  LogLeftFrom,
  LogSensor,
  LogTime,
  LogTimeZone,
  LogTool,
} from './run-log-cells'

type Errors = { q?: string; span?: string }

function LookupForm({ q, from, to }: { q: string; from: string; to: string }) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const [subject, setSubject] = useState(q)
  const [span, setSpan] = useState(() => {
    const d = defaultLookupSpan()
    return { from: (from && toLocalField(from)) || d.from, to: (to && toLocalField(to)) || d.to }
  })
  const [errors, setErrors] = useState<Errors>({})

  const qError = fieldErrorProps('lookup-q', errors.q)
  const spanError = fieldErrorProps('lookup-span', errors.span)

  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = e.currentTarget
    const found = lookupSubject(subject)
    const next = { from: fromLocalField(span.from), to: fromLocalField(span.to, true) }
    const problem = lookupSpanProblem(next.from, next.to)
    setErrors({
      q: found ? undefined : t('scans.lookup.badSubject'),
      span: problem ? t(`scans.lookup.span.${problem}`) : undefined,
    })
    if (!found || problem) {
      focusFirstInvalid(form)
      return
    }
    setSubject(found)
    const params = new URLSearchParams(window.location.search)
    params.set('host', found)
    params.set('from', next.from)
    params.set('to', next.to)
    pushUrlSearch(params)
  }

  return (
    <form onSubmit={submit} noValidate className="space-y-2" data-testid="lookup-form">
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1 basis-72 space-y-1.5 md:max-w-md">
          <Label htmlFor="lookup-q">{t('scans.lookup.subject')}</Label>
          <Input
            id="lookup-q"
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder={example('app.example.com')}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            {...qError.control}
          />
        </div>
        <div className="space-y-1.5 max-md:w-full">
          <Label htmlFor="lookup-from">{t('scans.lookup.from')}</Label>
          <Input
            id="lookup-from"
            type="datetime-local"
            value={span.from}
            onChange={(e) => setSpan((s) => ({ ...s, from: e.target.value }))}
            {...spanError.control}
          />
        </div>
        <div className="space-y-1.5 max-md:w-full">
          <Label htmlFor="lookup-to">{t('scans.lookup.to')}</Label>
          <Input
            id="lookup-to"
            type="datetime-local"
            value={span.to}
            onChange={(e) => setSpan((s) => ({ ...s, to: e.target.value }))}
            {...spanError.control}
          />
        </div>
        <Button type="submit" className="max-md:w-full">
          <Search className="h-4 w-4" aria-hidden />
          {t('scans.lookup.submit')}
        </Button>
      </div>
      <FieldError {...qError.message} />
      <FieldError {...spanError.message} />
      <LogTimeZone from={fromLocalField(span.from)} to={fromLocalField(span.to)} />
    </form>
  )
}

/** The answer in one line, and what it rests on. */
export function LookupAnswer({ result, q }: { result: RunLogLookup; q: string }) {
  const { t } = useTranslation()
  const matches = result.matches ?? []
  if (result.answer === 'yes') {
    const tasks = new Set(matches.map((m) => m.task?.task_id)).size
    return (
      <DetailCallout tone="info" icon={CircleCheck} title={t('scans.lookup.yes')}>
        {t('scans.lookup.yesWhy', undefined, { count: tasks, q })}
      </DetailCallout>
    )
  }
  if (result.answer === 'likely') {
    return (
      <DetailCallout tone="info" icon={CircleCheck} title={t('scans.lookup.likely')}>
        {t('scans.lookup.likelyWhy')}
      </DetailCallout>
    )
  }
  if (result.answer === 'no') {
    return (
      <DetailCallout tone="info" icon={CircleSlash} title={t('scans.lookup.no')}>
        {(result.tasks ?? 0) > 0
          ? t('scans.lookup.noWhy', undefined, { count: result.tasks ?? 0 })
          : t('scans.lookup.noTasks')}
      </DetailCallout>
    )
  }
  const reasons = [
    (result.unrecorded_tasks ?? 0) > 0 &&
      t('scans.lookup.unrecorded', undefined, {
        count: result.unrecorded_tasks ?? 0,
      }),
    (result.unknown_source_tasks ?? 0) > 0 &&
      t('scans.lookup.unknownSource', undefined, { count: result.unknown_source_tasks ?? 0 }),
    result.incomplete && t('scans.lookup.incomplete'),
    (result.unplaced_tasks ?? 0) > 0 &&
      t('scans.lookup.unplaced', undefined, { count: result.unplaced_tasks ?? 0 }),
    result.limited && t('scans.lookup.limited'),
  ].filter(Boolean) as string[]
  return (
    <DetailCallout tone="warning" icon={CircleAlert} title={t('scans.lookup.notRecorded')}>
      {reasons.map((r) => (
        <p key={r}>{r}</p>
      ))}
    </DetailCallout>
  )
}

function Matches({ matches }: { matches: RunLogMatch[] }) {
  const { t } = useTranslation()
  const router = useRouter()
  const columns = useMemo<ColumnDef<RunLogMatch>[]>(
    () => [
      {
        id: 'host',
        header: t('scans.runLog.col.host'),
        enableSorting: false,
        meta: { kind: 'name', pin: 'start', label: t('scans.runLog.col.host') },
        cell: ({ row }) => {
          const host = toDisplayText(row.original.host, 253)
          return (
            <span className="block truncate font-medium" title={host || undefined}>
              {host || t('scans.lookup.hostCount', undefined, { count: row.original.hosts ?? 0 })}
            </span>
          )
        },
      },
      {
        id: 'match',
        header: t('scans.lookup.col.match'),
        enableSorting: false,
        meta: { kind: 'text', label: t('scans.lookup.col.match'), cardFigure: true },
        cell: ({ row }) => (
          <span className="whitespace-nowrap">
            {row.original.match === 'source'
              ? t('scans.lookup.matchSource')
              : row.original.match === 'job'
                ? t('scans.lookup.matchJob')
                : t('scans.lookup.matchTarget')}
          </span>
        ),
      },
      {
        id: 'first',
        header: t('scans.runLog.col.first'),
        accessorFn: (m) => m.first_at ?? '',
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
        accessorFn: (m) => m.last_at ?? '',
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
        accessorFn: (m) => m.requests ?? 0,
        meta: { kind: 'number', label: t('scans.runLog.col.requests'), dropOrder: 3 },
        cell: ({ row }) => <LogCount value={row.original.requests} />,
      },
      {
        id: 'from',
        header: t('scans.runLog.col.leftFrom'),
        enableSorting: false,
        meta: { kind: 'text', label: t('scans.runLog.col.leftFrom'), dropOrder: 4 },
        cell: ({ row }) => <LogLeftFrom task={row.original.task ?? { via: 'unknown' }} />,
      },
      {
        id: 'tool',
        header: t('scans.runLog.col.tool'),
        enableSorting: false,
        meta: { kind: 'text', label: t('scans.runLog.col.tool'), dropOrder: 2 },
        cell: ({ row }) => <LogTool task={row.original.task ?? { tool: '' }} />,
      },
      {
        id: 'sensor',
        header: t('scans.runLog.col.sensor'),
        enableSorting: false,
        meta: { kind: 'text', label: t('scans.runLog.col.sensor'), dropOrder: 1 },
        cell: ({ row }) => <LogSensor task={row.original.task ?? { via: 'unknown' }} />,
      },
    ],
    [t]
  )
  return (
    <DataTable
      columns={columns}
      data={matches}
      caption={t('scans.lookup.matches')}
      getRowId={(m) => `${m.match} ${m.task?.task_id} ${m.host ?? ''}`}
      onRowClick={(m) => {
        // The run, on its run log.
        if (m.task?.run_id) router.push(`${runHref(m.task.run_id)}&run_tab=log`)
      }}
      showSearch={false}
      showPagination={matches.length > DEFAULT_TABLE_PAGE_SIZE}
      paginationNoun={t('scans.lookup.matchesNoun')}
    />
  )
}

export function TrafficLookup() {
  const { t } = useTranslation()
  const params = useUrlParams()
  // Not `q`: the Runs list, opened from a match, would take it as its search.
  const q = params.get('host') ?? ''
  const from = params.get('from') ?? ''
  const to = params.get('to') ?? ''
  const url = q ? scanRunEndpoints.lookup(q, from, to) : null
  // The question on the page now: one that was left is not asked again.
  const asked = useRef<string | null>(null)
  useEffect(() => {
    asked.current = url
    return () => {
      asked.current = null
    }
  }, [url])
  const { data, error, isLoading, isValidating, mutate } = useSWR<RunLogLookup>(
    url,
    (one: string) =>
      askWhileLookupsRun(
        () => get<RunLogLookup>(one),
        () => asked.current === one
      ),
    { revalidateOnFocus: false }
  )
  const othersRun = lookupsRunningWait(error) !== null
  const matches = data?.matches ?? []
  return (
    <PageStack>
      <PageLead
        state={t('scans.lookup.lead', 'Find which scan sent the traffic')}
        help={t('scans.header.description')}
      />
      {/* Keyed by the URL, so Back and a shared link fill the fields too. */}
      <LookupForm key={`${q} ${from} ${to}`} q={q} from={from} to={to} />
      <div aria-live="polite" className="space-y-4">
        {!q ? (
          <EmptyState
            icon={Search}
            title={t('scans.lookup.startTitle')}
            description={t('scans.lookup.startHint')}
          />
        ) : othersRun && !isValidating ? (
          <EmptyState
            icon={Hourglass}
            title={t('scans.lookup.busyTitle')}
            description={t('scans.lookup.busyHint')}
            action={
              <Button variant="outline" onClick={() => void mutate()}>
                {t('common.retry')}
              </Button>
            }
          />
        ) : error && !othersRun ? (
          <ErrorState title={t('scans.lookup.noun')} error={error} onRetry={() => void mutate()} />
        ) : isLoading || othersRun || !data ? (
          <Skeleton className="h-16 w-full" />
        ) : (
          <>
            <LookupAnswer result={data} q={toDisplayText(q, 253)} />
            {matches.length > 0 && <Matches matches={matches} />}
          </>
        )}
      </div>
    </PageStack>
  )
}
