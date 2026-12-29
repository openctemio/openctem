'use client'

/** AI work: one's own questions to the AI, and the checks of many findings. */
import { useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'

import { Main } from '@/components/layout'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsCount, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useTranslation } from '@/context/i18n-provider'
import { DataTable } from '@/features/shared/components/data-table/data-table'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { QueueCard, QueueEmpty } from '@/features/shared/components/queue'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { TonePill, type PillTone } from '@/features/shared/components/tone-pill'
import { useListParams } from '@/hooks/use-list-params'
import { formatDateTime } from '@/lib/app-locale'
import { Permission, useCanMutate, usePermissions } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { useAIChecks } from '../api/use-ai-checks'
import { useAIQuestions, type QuestionGroup } from '../api/use-ai-questions'
import { useAINotSetUp, useNoAIAccess } from '../api/use-ai-usable'
import { NoAIAccess } from '@/features/ai-access'
import type { CheckListItem } from '../types'
import { QUESTION_PAGE_SIZES, QuestionsTable } from './questions-table'

const STATE: Record<CheckListItem['state'], { tone: PillTone; text: string }> = {
  preparing: { tone: 'info', text: 'Getting ready' },
  ready: { tone: 'warning', text: 'Waits for you to start it' },
  in_line: { tone: 'muted', text: 'Waits in line' },
  trial: { tone: 'info', text: 'Trial runs' },
  review: { tone: 'warning', text: 'Trial waits for you' },
  running: { tone: 'info', text: 'Working' },
  done: { tone: 'success', text: 'Done' },
  stopped: { tone: 'muted', text: 'Ended' },
}

function StatePill({ row }: { row: CheckListItem }) {
  const { t } = useTranslation()
  const ended = row.state === 'done' || row.state === 'stopped'
  if (row.held && !ended) {
    return <TonePill tone="warning" label={t('aiWork.state.held', 'Stands still')} />
  }
  const known = Object.hasOwn(STATE, row.state) ? row.state : 'running'
  return <TonePill tone={STATE[known].tone} label={t(`aiWork.state.${known}`, STATE[known].text)} />
}

/** Nothing given yet: the one next step this person can take. */
function NoWork() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const notSetUp = useAINotSetUp()
  const noAccess = useNoAIAccess()
  const mayChange = useCanMutate('PUT /api/v1/organization/settings/ai')
  // What the findings page asks for before it offers "Give to AI".
  const mayGive =
    can(Permission.AITriageTrigger) &&
    can(Permission.FindingsWrite) &&
    can(Permission.FindingsBulkUpdate)

  if (noAccess) return <NoAIAccess />
  if (notSetUp) {
    return (
      <QueueEmpty
        kind="first-run"
        title={t('aiWork.list.notSetUp', 'AI is not set up yet')}
        hint={
          mayChange
            ? t('aiWork.list.setUpHint', 'Connect a model and turn AI on, then give it findings.')
            : t('aiWork.list.askAdmin', 'Ask an administrator of your organization to set it up.')
        }
        action={
          mayChange ? (
            <Button asChild>
              <Link href="/settings/ai">
                {t('aiWork.action.connection', 'Open the AI settings')}
              </Link>
            </Button>
          ) : undefined
        }
      />
    )
  }
  return (
    <QueueEmpty
      kind="first-run"
      title={t('aiWork.list.empty', 'No work given yet')}
      hint={
        mayGive
          ? t('aiWork.list.emptyHint', 'Filter the findings list, then choose Give to AI.')
          : t('aiWork.list.emptyReader', 'Findings that people give to the AI show here.')
      }
      action={
        mayGive ? (
          <Button asChild>
            <Link href="/findings">{t('aiWork.list.toFindings', 'Open findings')}</Link>
          </Button>
        ) : undefined
      }
    />
  )
}

/** The checks of many findings that this person may see, the newest first. */
function LargeChecks() {
  const { t } = useTranslation()
  const list = useListParams({})
  const { data, error, isLoading, isValidating, mutate } = useAIChecks(list.page, list.perPage)
  const title = t('aiWork.tab.checks', 'Large checks')

  const columns = useMemo<ColumnDef<CheckListItem>[]>(() => {
    const given = t('aiWork.list.given', 'Given')
    const by = t('aiWork.list.by', 'Given by')
    const state = t('aiWork.list.state', 'State')
    const ended = t('aiWork.list.ended', 'Ended')
    return [
      {
        id: 'given',
        meta: { kind: 'name', label: given },
        header: given,
        cell: ({ row }) => (
          <Link
            href={`/ai-work/${encodeURIComponent(row.original.id)}`}
            className="font-medium hover:underline"
          >
            {formatDateTime(row.original.created_at)}
          </Link>
        ),
      },
      {
        id: 'by',
        meta: { kind: 'text', label: by },
        header: by,
        cell: ({ row }) => (
          <span dir="auto">{toDisplayText(row.original.started_by_name ?? '', 80)}</span>
        ),
      },
      {
        id: 'state',
        meta: { kind: 'status', label: state },
        header: state,
        cell: ({ row }) => <StatePill row={row.original} />,
      },
      {
        id: 'ended',
        meta: { kind: 'date', label: ended },
        header: ended,
        cell: ({ row }) => (
          <RelativeTime
            date={row.original.ended_at}
            past
            emptyTitle={t('aiWork.list.notEnded', 'Not ended')}
          />
        ),
      },
    ]
  }, [t])

  return (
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
      pageCount={data?.total_pages ?? 0}
      rowCount={data?.total ?? 0}
      pagination={list.pagination}
      onPaginationChange={list.setPagination}
      getRowId={(r) => r.id}
      emptyState={<NoWork />}
      mobileRow={(row) => (
        <QueueCard
          href={`/ai-work/${encodeURIComponent(row.id)}`}
          title={
            <Link href={`/ai-work/${encodeURIComponent(row.id)}`} className="font-medium">
              {formatDateTime(row.created_at)}
            </Link>
          }
          state={<StatePill row={row} />}
          meta={[
            <span key="by" dir="auto">
              {toDisplayText(row.started_by_name ?? '', 80)}
            </span>,
          ]}
        />
      )}
    />
  )
}

const TABS = ['needs_look', 'working', 'finished'] as const
const CHECKS = 'checks'

/**
 * AI work: what this person asked the AI, by what is to be done now, and the
 * checks of many findings.
 */
export function AIWorkListPage() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const mayRead = can(Permission.AITriageRead)
  const list = useListParams({
    pageSizes: QUESTION_PAGE_SIZES,
    filters: { tab: TABS[0] },
  })
  const wanted = list.filters.tab
  const checks = wanted === CHECKS && mayRead
  const group = TABS.find((k) => k === wanted) ?? TABS[0]
  const questions = useAIQuestions({
    group,
    search: list.searchTerm,
    page: checks ? 1 : list.page,
    perPage: list.perPage,
  })
  const counts = questions.data?.counts
  const label: Record<QuestionGroup, string> = {
    needs_look: t('aiWork.tab.needsLook', 'Needs your look'),
    working: t('aiWork.tab.working', 'Waiting and working'),
    finished: t('aiWork.tab.finished', 'Done'),
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('aiWork.list.title', 'AI work')}
          description={t(
            'aiWork.list.description',
            'The AI prepares the findings you gave it, and people decide.'
          )}
        />
        <Tabs
          value={checks ? CHECKS : group}
          onValueChange={(v) => {
            list.reset()
            list.setFilter('tab', v)
          }}
        >
          <TabsList aria-label={t('aiWork.list.title', 'AI work')}>
            {TABS.map((k) => (
              <TabsTrigger key={k} value={k}>
                {label[k]}
                <TabsCount value={counts?.[k] || null} />
              </TabsTrigger>
            ))}
            {mayRead && (
              <TabsTrigger value={CHECKS}>{t('aiWork.tab.checks', 'Large checks')}</TabsTrigger>
            )}
          </TabsList>
          <TabsContent value={checks ? CHECKS : group}>
            {checks ? (
              <LargeChecks />
            ) : (
              <QuestionsTable
                group={group}
                list={list}
                read={questions}
                nothingAsked={<NoWork />}
              />
            )}
          </TabsContent>
        </Tabs>
      </PageStack>
    </Main>
  )
}
