'use client'

/** The AI's answers in groups: what waits for people first, serious first. */
import { useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'

import { Main } from '@/components/layout'
import { useBreadcrumbTitle } from '@/components/layout/breadcrumb-title'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { DataTable } from '@/features/shared/components/data-table/data-table'
import { AIBadge } from '@/features/shared/components/ai-badge'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { QueueCard, QueueEmpty } from '@/features/shared/components/queue'
import { SegmentedLens } from '@/features/shared/components/segmented-lens'
import { TonePill } from '@/features/shared/components/tone-pill'
import { useListParams } from '@/hooks/use-list-params'
import { formatNumber } from '@/lib/app-locale'
import { SEVERITY_LABELS, SEVERITY_LEVELS } from '@/lib/severity'
import { toDisplayText } from '@/lib/untrusted-text'
import { useAICheck, useCheckGroups } from '../api/use-ai-checks'
import { useVisit } from '../api/use-visit'
import { notAsked, verdictLabel, whyLabel } from '../lib/kinds'
import { parameterLabel } from '../lib/parameter'
import type { CheckGroup, Verdict } from '../types'
import { checkTitle } from './check-page'

const VERDICTS: Verdict[] = ['likely_false_positive', 'real', 'cannot_tell']

export function seriousHref(checkId: string): string {
  return `/ai-work/${encodeURIComponent(checkId)}/one-by-one`
}

/** The way to what no group decision covers; nothing when there is none. */
function SeriousBand({ id, count }: { id: string; count: number }) {
  const { t } = useTranslation()
  if (count === 0) return null
  return (
    <div className="bg-card flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3">
      <p className="text-sm">
        {t(
          'aiWork.one.waiting',
          '{count, plural, one {# finding} other {# findings}} to decide one by one: Critical, High or known exploited, called a likely false positive.',
          { count }
        )}
      </p>
      <Button asChild>
        <Link href={seriousHref(id)}>{t('aiWork.group.oneByOne', 'Decide them one by one')}</Link>
      </Button>
    </div>
  )
}

export function groupHref(checkId: string, key: string): string {
  return `/ai-work/${encodeURIComponent(checkId)}/results/${encodeURIComponent(key)}`
}

/** The check of the tool, and what tells two groups of it apart. */
function GroupName({ checkId, group }: { checkId: string; group: CheckGroup }) {
  const { t } = useTranslation()
  const detail =
    group.verdict === 'cannot_tell' ? whyLabel(t, group.why) : parameterLabel(t, group.parameter)
  return (
    <span className="block min-w-0">
      <Link href={groupHref(checkId, group.key)} className="font-medium hover:underline">
        <span dir="auto">
          {
            toDisplayText(group.check_name, 200) ||
              t('aiWork.group.noName', 'No check name') /* empty-mark-ok: it names the link */
          }
        </span>
      </Link>
      {detail && (
        <span dir="auto" className="text-muted-foreground block text-xs">
          {detail}
        </span>
      )}
    </span>
  )
}

function GroupState({ group }: { group: CheckGroup }) {
  const { t } = useTranslation()
  if (group.verdict === 'cannot_tell') return <EmptyCell />
  if (group.waiting === 0)
    return <TonePill tone="success" label={t('aiWork.group.decided', 'Decided')} />
  if (group.seen_by)
    return (
      <TonePill
        tone="info"
        label={t('aiWork.group.seenBy', '{name} is looking', {
          name: toDisplayText(group.seen_by.name, 60),
        })}
      />
    )
  return <TonePill tone="warning" label={t('aiWork.group.waits', 'Waits')} />
}

export function ResultsPage({ id }: { id: string }) {
  const { t } = useTranslation()
  const list = useListParams({ filters: { verdict: '', why: '' } })
  const verdict = VERDICTS.find((v) => v === list.filters.verdict) ?? VERDICTS[0]
  const onlyHidden = verdict === 'cannot_tell' && list.filters.why === 'value_hidden'
  const { data: check, error: checkError, mutate: reload } = useAICheck(id)
  useVisit(check)
  const { data, error, isLoading, isValidating, mutate } = useCheckGroups(id, {
    verdict,
    why: onlyHidden ? 'value_hidden' : undefined,
    page: list.page,
    perPage: list.perPage,
  })
  const hasHidden =
    onlyHidden ||
    (verdict === 'cannot_tell' &&
      ((data?.data ?? []).some(notAsked) ||
        (check?.estimate?.no_false_positive ?? []).some(
          (r) => r.reason === 'value_hidden' && r.findings > 0
        )))
  const title = t('aiWork.results.title', 'Answers of the AI')
  useBreadcrumbTitle(title)
  useBreadcrumbTitle(check ? checkTitle(t, check) : undefined, `/ai-work/${encodeURIComponent(id)}`)

  const columns = useMemo<ColumnDef<CheckGroup>[]>(() => {
    const name = t('aiWork.results.group', 'Group')
    const findings = t('aiWork.results.findings', 'Findings')
    const severity = t('aiWork.results.severity', 'Severity')
    const tool = t('aiWork.results.tool', 'Tool')
    const state = t('aiWork.results.state', 'State')
    return [
      {
        id: 'name',
        meta: { kind: 'name', label: name },
        header: name,
        cell: ({ row }) => <GroupName checkId={id} group={row.original} />,
      },
      {
        id: 'findings',
        meta: { kind: 'number', label: findings },
        header: findings,
        cell: ({ row }) => formatNumber(row.original.findings),
      },
      {
        id: 'severity',
        meta: { kind: 'text', label: severity },
        header: severity,
        cell: ({ row }) => <Severities counts={row.original.severities} />,
      },
      {
        id: 'tool',
        meta: { kind: 'text', label: tool },
        header: tool,
        cell: ({ row }) => <span dir="auto">{toDisplayText(row.original.tool, 60)}</span>,
      },
      {
        id: 'state',
        meta: { kind: 'status', label: state },
        header: state,
        cell: ({ row }) => <GroupState group={row.original} />,
      },
    ]
  }, [id, t])

  if (checkError && !check) {
    return (
      <Main>
        <ErrorState
          title={title}
          error={checkError}
          onRetry={() => void reload()}
          back={{ href: '/ai-work', label: t('aiWork.check.back', 'All AI work') }}
        />
      </Main>
    )
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={title}
          description={t(
            'aiWork.results.description',
            'Findings with the same check and the same answer. Nothing changes until you decide.'
          )}
        />
        <SeriousBand
          id={id}
          count={
            check?.level === 'prepare' && check.actions?.includes('decide')
              ? (check.one_by_one_waiting ?? 0)
              : 0
          }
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
          toolbarStart={
            <>
              <SegmentedLens
                size="toolbar"
                label={t('aiWork.results.lens', 'Answer')}
                value={verdict}
                onChange={(v) => list.setFilter('verdict', v === VERDICTS[0] ? '' : v)}
                countNoun={t('aiWork.results.findings', 'Findings')}
                options={VERDICTS.map((v) => ({
                  value: v,
                  label: verdictLabel(t, v),
                  count: check?.counts.verdicts?.[v],
                }))}
              />
              {hasHidden && (
                <Button
                  type="button"
                  size="sm"
                  variant={onlyHidden ? 'secondary' : 'outline'}
                  aria-pressed={onlyHidden}
                  className="shrink-0"
                  onClick={() => list.setFilter('why', onlyHidden ? '' : 'value_hidden')}
                >
                  {t('aiWork.results.onlyNotAsked', 'Only not asked')}
                </Button>
              )}
            </>
          }
          toolbarEnd={onlyHidden ? undefined : <AIBadge source="ai_builtin" />}
          pageCount={data ? data.page + (data.has_more ? 1 : 0) : 0}
          pagination={list.pagination}
          onPaginationChange={list.setPagination}
          getRowId={(g) => g.key}
          emptyState={
            <QueueEmpty
              kind="nothing-waiting"
              title={t('aiWork.results.empty', 'No finding has this answer')}
            />
          }
          mobileRow={(g) => (
            <QueueCard
              href={groupHref(id, g.key)}
              title={<GroupName checkId={id} group={g} />}
              state={g.verdict === 'cannot_tell' ? undefined : <GroupState group={g} />}
              meta={[
                <span key="n">
                  {t('aiWork.group.count', '{count, plural, one {# finding} other {# findings}}', {
                    count: g.findings,
                  })}
                </span>,
                <Severities key="s" counts={g.severities} />,
              ]}
            />
          )}
        />
      </PageStack>
    </Main>
  )
}

/** "12 critical, 98 high": only the severities the group has. */
export function Severities({ counts }: { counts: Record<string, number> }) {
  const { t } = useTranslation()
  return (
    <span className="tabular-nums">
      {SEVERITY_LEVELS.filter((s) => (counts[s] ?? 0) > 0)
        .map((s) => `${formatNumber(counts[s])} ${t(`severity.${s}`, SEVERITY_LABELS[s])}`)
        .join(', ')}
    </span>
  )
}
