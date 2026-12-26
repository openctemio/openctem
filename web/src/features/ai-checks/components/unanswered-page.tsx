'use client'

/** The findings of a check without an answer of the AI, each with the reason. */
import { useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'

import { Main } from '@/components/layout'
import { useBreadcrumbTitle } from '@/components/layout/breadcrumb-title'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { triageFailureMessage } from '@/features/ai-triage/lib/messages'
import { CellText } from '@/features/shared/components/cell-text'
import { DataTable } from '@/features/shared/components/data-table/data-table'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { QueueCard, QueueEmpty } from '@/features/shared/components/queue'
import { SeverityBadge } from '@/features/shared/components/severity-badge'
import { useListParams } from '@/hooks/use-list-params'
import { toDisplayText } from '@/lib/untrusted-text'
import { useAICheck, useUnanswered } from '../api/use-ai-checks'
import { useVisit } from '../api/use-visit'
import { checkTitle } from './check-page'
import { kindLabel, leftOutLabel } from '../lib/kinds'
import type { UnansweredItem } from '../types'

export function UnansweredPage({ id }: { id: string }) {
  const { t } = useTranslation()
  const list = useListParams({})
  const { data: check } = useAICheck(id)
  useVisit(check)
  const model = check?.model
  const { data, error, isLoading, isValidating, mutate } = useUnanswered(id, {
    page: list.page,
    perPage: list.perPage,
  })
  const title = t('aiWork.without.title', 'Findings without an answer')
  useBreadcrumbTitle(title)
  useBreadcrumbTitle(check ? checkTitle(t, check) : undefined, `/ai-work/${encodeURIComponent(id)}`)

  const columns = useMemo<ColumnDef<UnansweredItem>[]>(() => {
    const finding = t('aiWork.without.finding', 'Finding')
    const kind = t('aiWork.without.kind', 'Kind')
    const severity = t('aiWork.results.severity', 'Severity')
    const why = t('aiWork.without.why', 'Why')
    return [
      {
        id: 'finding',
        meta: { kind: 'name', label: finding },
        header: finding,
        cell: ({ row }) => <FindingName item={row.original} />,
      },
      {
        id: 'kind',
        meta: { kind: 'text', label: kind },
        header: kind,
        cell: ({ row }) => kindLabel(t, row.original.kind),
      },
      {
        id: 'severity',
        meta: { kind: 'severity', label: severity },
        header: severity,
        cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
      },
      {
        id: 'why',
        meta: { kind: 'text', label: why },
        header: why,
        // The reason says what to do, so it takes a second line.
        cell: ({ row }) => <CellText>{whyText(t, row.original, model)}</CellText>,
      },
    ]
  }, [t, model])

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={title}
          description={t('aiWork.without.description', 'A person decides these; the AI did not.')}
        />
        <DataTable
          columns={columns}
          data={data?.data ?? []}
          caption={title}
          isLoading={isLoading && !data}
          isRefreshing={isValidating && !!data}
          error={data ? undefined : error}
          onRetry={() => void mutate()}
          errorTitle={title}
          manualPagination
          showSearch={false}
          showColumnToggle={false}
          pageCount={data ? Math.ceil(data.total / data.per_page) : 0}
          rowCount={data?.total ?? 0}
          pagination={list.pagination}
          onPaginationChange={list.setPagination}
          getRowId={(f) => f.finding_id}
          emptyState={
            <QueueEmpty
              kind="nothing-waiting"
              title={t('aiWork.without.empty', 'Every finding has an answer')}
            />
          }
          mobileRow={(f) => (
            <QueueCard
              href={findingHref(f)}
              title={<FindingName item={f} />}
              meta={[
                <SeverityBadge key="s" severity={f.severity} />,
                <span key="k">{kindLabel(t, f.kind)}</span>,
                <span key="w">{whyText(t, f, model)}</span>,
              ]}
            />
          )}
        />
      </PageStack>
    </Main>
  )
}

const findingHref = (f: UnansweredItem) => `/findings/${encodeURIComponent(f.finding_id)}`

function FindingName({ item }: { item: UnansweredItem }) {
  return (
    <span className="block min-w-0">
      <Link href={findingHref(item)} className="font-medium hover:underline">
        <span dir="auto">{toDisplayText(item.title, 200)}</span>
      </Link>
      {item.location && (
        <span dir="auto" className="text-muted-foreground block text-xs">
          {toDisplayText(item.location, 200)}
        </span>
      )}
    </span>
  )
}

type Translate = ReturnType<typeof useTranslation>['t']

function whyText(t: Translate, item: UnansweredItem, model?: string): string {
  if (item.outcome === 'left_out')
    return t('aiWork.without.leftOut', 'Not asked: {reason}', {
      reason: leftOutLabel(t, item.reason),
    })
  if (item.reason === 'no_answer') return t('aiWork.without.noAnswer', 'The AI gave no answer.')
  return triageFailureMessage(t, item.reason, model)
}
