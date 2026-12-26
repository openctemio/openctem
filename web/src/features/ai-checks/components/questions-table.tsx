'use client'

/** One group of what a person asked the AI: one finding a row. */
import { useMemo, type ReactNode } from 'react'
import type { ColumnDef } from '@tanstack/react-table'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { AiJobState } from '@/features/ai-triage/components/ai-job-state'
import { KeepAnswerButton } from '@/features/ai-triage/components/keep-answer-button'
import { BreakText } from '@/features/shared/components/break-text'
import { DataTable } from '@/features/shared/components/data-table/data-table'
import { QueueCard, QueueEmpty } from '@/features/shared/components/queue'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { SeverityBadge } from '@/features/shared/components/severity-badge'
import { StackedCell } from '@/features/shared/components/stacked-cell'
import type { ListParams } from '@/hooks/use-list-params'
import { normalizeSeverity } from '@/lib/severity'
import { toDisplayText } from '@/lib/untrusted-text'
import type { AIQuestion, QuestionGroup, useAIQuestions } from '../api/use-ai-questions'
import { answerWords, outcomeWords } from '../lib/question-words'

/** The sizes a page may have; the server gives at most 50. */
export const QUESTION_PAGE_SIZES = [25, 50] as const

const hrefOf = (q: AIQuestion) => `/findings/${encodeURIComponent(q.finding?.id ?? '')}`
const titleOf = (q: AIQuestion) => toDisplayText(q.finding?.title ?? '', 300)

/** The two lines of a row, as StackedCell writes them. */
const IN_A_ROW = 'space-y-0 text-[13px] [&_p]:text-xs'

function Answer({ q }: { q: AIQuestion }) {
  const { t } = useTranslation()
  if (q.state === 'waiting' || q.state === 'on_hold' || q.state === 'working') {
    return (
      <AiJobState
        state={q.state}
        waitReason={q.wait_reason}
        ahead={q.ahead}
        aboutSeconds={q.about_seconds}
        className={IN_A_ROW}
      />
    )
  }
  if (q.state === 'no_answer')
    return <AiJobState state="no_answer" errorCode={q.error_code} className={IN_A_ROW} />
  const reason = toDisplayText(q.reason ?? '', 200)
  const after = outcomeWords(t, q, toDisplayText(q.look?.name ?? '', 80))
  return (
    <StackedCell
      primary={answerWords(t, q)}
      secondary={
        reason || after ? (
          <span dir="auto" title={reason}>
            {after || reason}
          </span>
        ) : undefined
      }
      secondaryLines={2}
    />
  )
}

export function QuestionsTable({
  group,
  list,
  read,
  nothingAsked,
}: {
  group: QuestionGroup
  list: ListParams<'tab'>
  read: ReturnType<typeof useAIQuestions>
  /** Shown when this person has asked nothing at all. */
  nothingAsked: ReactNode
}) {
  const { t } = useTranslation()
  const { data, error, isLoading, isValidating, mutate } = read
  const counts = data?.counts
  const searching = list.q.trim() !== ''

  const columns = useMemo<ColumnDef<AIQuestion>[]>(() => {
    const finding = t('aiWork.question.finding', 'Finding')
    const severity = t('aiWork.question.severity', 'Severity now')
    const says =
      group === 'working'
        ? t('aiWork.question.state', 'Where it stands')
        : t('aiWork.question.says', 'The AI says')
    const asked = t('aiWork.question.asked', 'Asked')
    const shown: ColumnDef<AIQuestion>[] = [
      {
        id: 'finding',
        meta: { kind: 'name', label: finding },
        header: finding,
        cell: ({ row }) => (
          <StackedCell
            primary={
              <Link href={hrefOf(row.original)} className="hover:underline" dir="auto">
                {titleOf(row.original)}
              </Link>
            }
            secondary={toDisplayText(row.original.finding?.location ?? '', 200)}
            truncate
          />
        ),
      },
      {
        id: 'severity',
        meta: { kind: 'status', label: severity },
        header: severity,
        cell: ({ row }) => (
          <SeverityBadge severity={normalizeSeverity(row.original.finding?.severity) ?? 'info'} />
        ),
      },
      {
        id: 'says',
        meta: { kind: 'text', label: says },
        header: says,
        cell: ({ row }) => <Answer q={row.original} />,
      },
      {
        id: 'asked',
        meta: { kind: 'date', label: asked },
        header: asked,
        cell: ({ row }) => <RelativeTime date={row.original.asked_at} past />,
      },
    ]
    if (group === 'needs_look') {
      shown.push({
        id: 'actions',
        meta: { kind: 'actions' },
        enableHiding: false,
        cell: ({ row }) => (
          <KeepAnswerButton
            findingId={row.original.finding?.id ?? ''}
            answerId={row.original.id}
            title={titleOf(row.original)}
            onDone={() => mutate()}
          />
        ),
      })
    }
    return shown
  }, [t, group, mutate])

  const empty = () => {
    if (searching) {
      return (
        <QueueEmpty kind="no-match" title={t('aiWork.question.noMatch', 'No finding matches')} />
      )
    }
    if (counts && counts.needs_look + counts.working + counts.finished === 0) return nothingAsked
    if (group === 'needs_look') {
      return (
        <QueueEmpty
          kind="nothing-waiting"
          title={t('aiWork.question.nothingToLook', 'No answer needs your look')}
          hint={
            counts && counts.working > 0
              ? t(
                  'aiWork.question.stillWorking',
                  '{count, plural, one {The AI still has # finding to look at.} other {The AI still has # findings to look at.}}',
                  { count: counts.working }
                )
              : undefined
          }
        />
      )
    }
    return (
      <QueueEmpty
        kind="nothing-waiting"
        title={
          group === 'working'
            ? t('aiWork.question.nothingOpen', 'The AI has nothing to do for you')
            : t('aiWork.question.nothingDone', 'Nothing is done yet')
        }
      />
    )
  }

  return (
    <DataTable
      columns={columns}
      data={data?.data ?? []}
      caption={t('aiWork.list.title', 'AI work')}
      isLoading={isLoading && !data}
      isRefreshing={isValidating && !!data}
      error={data ? undefined : error}
      onRetry={() => void mutate()}
      errorTitle={t('aiWork.list.title', 'AI work')}
      manualPagination
      defaultDensity="comfortable"
      pinActions
      showColumnToggle={false}
      search={{
        value: list.q,
        onChange: list.setSearch,
        placeholder: t('aiWork.question.search', 'Search findings or assets…'),
      }}
      pageSizeOptions={[...QUESTION_PAGE_SIZES]}
      rowCount={data?.total ?? 0}
      pagination={list.pagination}
      onPaginationChange={list.setPagination}
      getRowId={(q) => q.id}
      emptyState={empty()}
      mobileRow={(q) => (
        <QueueCard
          href={hrefOf(q)}
          title={
            <Link href={hrefOf(q)} className="font-medium" dir="auto">
              {titleOf(q)}
            </Link>
          }
          state={<SeverityBadge severity={normalizeSeverity(q.finding?.severity) ?? 'info'} />}
          meta={[
            <RelativeTime key="asked" date={q.asked_at} past />,
            q.finding?.location ? (
              <span key="asset" dir="auto" className="break-words">
                <BreakText>{toDisplayText(q.finding.location, 200)}</BreakText>
              </span>
            ) : null,
          ]}
          reason={<Answer q={q} />}
          actions={
            q.needs_look ? (
              <KeepAnswerButton
                findingId={q.finding?.id ?? ''}
                answerId={q.id}
                title={titleOf(q)}
                onDone={() => mutate()}
              />
            ) : undefined
          }
        />
      )}
    />
  )
}
