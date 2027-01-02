'use client'

/** AI work: one's own questions to the AI, and the checks of many findings. */
import { Fragment, useMemo, type ReactNode } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { ShieldQuestion } from 'lucide-react'

import { Main } from '@/components/layout'
import Link from '@/components/link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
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
import { useConnectedAI, type ConnectedApp } from '../api/use-connected-ai'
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

/** A translated line with elements where it has `{app}` and `{when}`. */
function fill(text: string, parts: { app?: ReactNode; when?: ReactNode }): ReactNode {
  return text.split(/(\{app\}|\{when\})/).map((piece, i) => {
    const part = piece === '{app}' ? parts.app : piece === '{when}' ? parts.when : piece
    return <Fragment key={i}>{part}</Fragment>
  })
}

/** An application's name: its own untrusted text, marked when nobody verified it. */
function AppName({ app }: { app: ConnectedApp }) {
  const { t } = useTranslation()
  const name = app.name.trim()
  return (
    <>
      <bdi className="break-words">
        {name ? toDisplayText(name, 40) : t('aiWork.list.unnamedApp', 'An AI app')}
      </bdi>
      {app.unverified && (
        <>
          {' '}
          <Badge variant="outline" className="gap-1 align-middle">
            <ShieldQuestion className="h-3 w-3" aria-hidden />
            {t('mcp.client.unverified', 'Unverified')}
          </Badge>
        </>
      )}
    </>
  )
}

/** The person's AI is a connected application: say so, and when it was last used. */
function AppsConnected({ apps }: { apps: ConnectedApp[] }) {
  const { t } = useTranslation()
  const [last] = apps
  const one = apps.length === 1
  const app = <AppName app={last} />
  const when = <RelativeTime date={last.lastUsedAt} past />
  const values = { app: '{app}', when: '{when}' }
  let hint: string
  if (!last.lastUsedAt) {
    hint = t('aiWork.list.connectedUnused', 'Not used yet.')
  } else if (one) {
    hint = t(
      'aiWork.list.connectedHint',
      'Last used {when}; its work on findings is not listed here yet.',
      values
    )
  } else {
    hint = t(
      'aiWork.list.connectedHintMany',
      '{app} was used last, {when}; work on findings is not listed here yet.',
      values
    )
  }
  return (
    <QueueEmpty
      kind="first-run"
      title={
        one
          ? fill(t('aiWork.list.connectedOne', '{app} is connected', values), { app })
          : t(
              'aiWork.list.connectedMany',
              '{count, plural, one {# AI app is connected} other {# AI apps are connected}}',
              { count: apps.length }
            )
      }
      hint={fill(hint, { app, when })}
      action={
        <Button asChild>
          <Link href="/settings/me/connected-apps">
            {t('aiWork.list.connectedApps', 'Connected apps')}
          </Link>
        </Button>
      }
    />
  )
}

/**
 * Before the page says that this person has no AI here, it looks for an
 * application they connected. Nothing is said until that is read, so no
 * sentence is shown and then taken back.
 */
function UnlessAppConnected({ none, unread }: { none: ReactNode; unread: ReactNode }) {
  const { loading, failed, apps } = useConnectedAI()
  if (loading) {
    return (
      <div data-testid="connected-apps-loading" className="flex flex-col items-center gap-2 py-8">
        <Skeleton className="h-4 w-40" />
        <Skeleton className="h-4 w-64 max-w-full" />
      </div>
    )
  }
  if (failed) return unread
  return apps.length > 0 ? <AppsConnected apps={apps} /> : none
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

  if (noAccess) return <UnlessAppConnected none={<NoAIAccess />} unread={<NoAIAccess />} />
  if (notSetUp) {
    const settings = mayChange ? (
      <Button asChild>
        <Link href="/settings/ai">{t('aiWork.action.connection', 'Open the AI settings')}</Link>
      </Button>
    ) : undefined
    return (
      <UnlessAppConnected
        none={
          <QueueEmpty
            kind="first-run"
            title={t('aiWork.list.notSetUp', 'AI is not set up yet')}
            hint={
              mayChange
                ? t(
                    'aiWork.list.setUpHint',
                    'Connect a model and turn AI on, then give it findings.'
                  )
                : t(
                    'aiWork.list.askAdmin',
                    'Ask an administrator of your organization to set it up.'
                  )
            }
            action={settings}
          />
        }
        // Whether an application is connected is not known: claim nothing.
        unread={
          <QueueEmpty
            kind="first-run"
            title={t('aiWork.list.empty', 'No work given yet')}
            action={settings}
          />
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
