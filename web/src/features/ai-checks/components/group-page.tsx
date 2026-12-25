'use client'

/**
 * One group of answers: the person opens the sample with its evidence, then
 * decides the group, or one reason of it when it has too many reasons.
 */
import { useState } from 'react'
import { ChevronLeft, ChevronRight, CircleCheck } from 'lucide-react'
import { toast } from 'sonner'

import { Main } from '@/components/layout'
import { useBreadcrumbTitle } from '@/components/layout/breadcrumb-title'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { runDismissUndo } from '@/features/findings/components/bulk-dismiss-result'
import { BreakText } from '@/features/shared/components/break-text'
import { AIBadge } from '@/features/shared/components/ai-badge'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { useListParams } from '@/hooks/use-list-params'
import { formatNumber } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { useAICheck, useCheckGroup } from '../api/use-ai-checks'
import { useVisit } from '../api/use-visit'
import { decisionBlock, type DecisionBlock } from '../lib/decide'
import { notAsked, verdictLabel, whyLabel } from '../lib/kinds'
import { decisionSentence } from '../lib/outcome'
import { parameterLabel } from '../lib/parameter'
import type { Choice, Decision, GroupItem, GroupView } from '../types'
import { checkTitle } from './check-page'
import { DecisionDialog, type DecisionTarget } from './decision-dialog'
import { Example } from './example'
import { Severities, seriousHref } from './results-page'

/** Findings of a group in one answer of the server. */
const PAGE = 100

export function GroupPage({ id, groupKey }: { id: string; groupKey: string }) {
  const { t } = useTranslation()
  const list = useListParams({ filters: { reason: '' } })
  const reason = list.filters.reason
  const { data: check } = useAICheck(id)
  useVisit(check)
  const whole = useCheckGroup(id, groupKey)
  const part = useCheckGroup(id, reason ? groupKey : null, { reason })
  const mayOneByOne = whole.data?.verdict === 'likely_false_positive'
  const serious = useCheckGroup(id, mayOneByOne ? groupKey : null, { oneByOne: true })
  const group = reason ? part.data : whole.data
  const error = whole.error ?? (reason ? part.error : undefined)
  const [target, setTarget] = useState<DecisionTarget | null>(null)
  const [openedHere, setOpenedHere] = useState<ReadonlySet<string>>(new Set())

  const results = `/ai-work/${encodeURIComponent(id)}/results`
  const name = whole.data
    ? toDisplayText(whole.data.check_name, 200) || t('aiWork.group.noName', 'No check name') // empty-mark-ok: it is the page's title
    : t('aiWork.results.group', 'Group')
  useBreadcrumbTitle(name)
  useBreadcrumbTitle(t('aiWork.results.title', 'Answers of the AI'), results)
  useBreadcrumbTitle(check ? checkTitle(t, check) : undefined, results.replace(/\/results$/, ''))

  const reload = () => {
    void whole.mutate()
    if (reason) void part.mutate()
    if (mayOneByOne) void serious.mutate()
  }
  const decided = (d: Decision) => {
    setTarget(null)
    const { ok, text } = decisionSentence(t, d)
    const bulk = d.bulk_id
    if (!ok) toast.warning(text)
    else
      toast.success(
        text,
        bulk
          ? {
              duration: 15_000,
              action: {
                label: t('findings.bulkDismiss.undo.action', 'Undo'),
                onClick: () => void runDismissUndo(t, bulk, reload),
              },
            }
          : undefined
      )
    reload()
  }

  if (error && !group) {
    return (
      <Main>
        <ErrorState
          title={t('aiWork.results.group', 'Group')}
          error={error}
          onRetry={reload}
          back={{ href: results, label: t('aiWork.results.title', 'Answers of the AI') }}
        />
      </Main>
    )
  }
  if (!whole.data || !group || !check) {
    return (
      <Main>
        <PageStack>
          <PageHeader title={name} />
          <Skeleton className="h-64 w-full rounded-lg" />
        </PageStack>
      </Main>
    )
  }

  const all = whole.data
  const mayDecide = check.actions?.includes('decide') ?? false
  const block = decisionBlock(group, check.level, { reason, openedHere })
  const canPress = mayDecide && !block
  const decide = (choice: Choice) =>
    setTarget({ checkId: id, groupKey, choice, ...(reason ? { reason } : {}) })
  const detail = [
    parameterLabel(t, all.parameter),
    toDisplayText(all.tool, 60),
    t('aiWork.group.count', '{count, plural, one {# finding} other {# findings}}', {
      count: group.findings,
    }),
  ].filter(Boolean)

  const isFalse = all.verdict === 'likely_false_positive'
  return (
    <Main>
      <PageStack>
        <PageHeader
          title={name}
          description={
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
              {!notAsked(all) && <AIBadge source="ai_builtin" />}
              <span className="font-medium">{verdictLabel(t, all.verdict)}</span>
              <span dir="auto">{detail.join(', ')}</span>
              <Severities counts={group.severities} />
            </span>
          }
        />

        {/* The decision, in words also on a phone, where header actions are icons. */}
        {mayDecide && all.verdict !== 'cannot_tell' && (
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              disabled={!canPress}
              aria-describedby={block ? 'ai-check-block' : undefined}
              onClick={() => decide(isFalse ? 'false_positive' : 'real')}
            >
              {isFalse
                ? t('aiWork.decide.falseTitle', 'Mark as false positive')
                : t('aiWork.decide.realTitle', 'Confirm as real')}
            </Button>
            {isFalse && (
              <Button
                type="button"
                variant="outline"
                disabled={!canPress}
                onClick={() => decide('real')}
              >
                {t('aiWork.group.areReal', 'They are real')}
              </Button>
            )}
          </div>
        )}

        {notAsked(all) && <p className="text-sm font-medium">{whyLabel(t, all.why)}</p>}
        {block && !(notAsked(all) && block.kind === 'cannot_tell') && (
          <p id="ai-check-block" className="text-sm" role="status">
            <BlockText block={block} group={all} />
          </p>
        )}
        {all.seen_by && (
          <p className="text-muted-foreground text-sm">
            {t('aiWork.group.seenBy', '{name} is looking', {
              name: toDisplayText(all.seen_by.name, 60),
            })}
          </p>
        )}
        {(serious.data?.total ?? 0) > 0 && mayDecide && check.level === 'prepare' && (
          <div className="bg-card flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3">
            <p className="text-sm">
              {t(
                'aiWork.group.serious',
                '{count} Critical, High or known exploited findings here are decided one by one.',
                { count: formatNumber(serious.data?.total ?? 0) }
              )}
            </p>
            <Button asChild variant="outline">
              <Link href={seriousHref(id)}>
                {t('aiWork.group.oneByOneAll', 'Decide all of this work one by one')}
              </Link>
            </Button>
          </div>
        )}
        <div
          className={cn(
            'grid gap-page',
            (all.reasons?.length ?? 0) > 1 && 'lg:grid-cols-[18rem_minmax(0,1fr)]'
          )}
        >
          {(all.reasons?.length ?? 0) > 1 && (
            <Reasons group={all} value={reason} onChange={(key) => list.setFilter('reason', key)} />
          )}
          {group.per_reason && !reason ? null : (
            <Sample
              key={reason}
              checkId={id}
              groupKey={groupKey}
              reason={reason}
              group={group}
              onOpened={(f) => setOpenedHere((s) => (s.has(f) ? s : new Set(s).add(f)))}
            />
          )}
        </div>
      </PageStack>
      {target && (
        <DecisionDialog target={target} onClose={() => setTarget(null)} onDecided={decided} />
      )}
    </Main>
  )
}

function BlockText({ block, group }: { block: DecisionBlock; group: GroupView }) {
  const { t } = useTranslation()
  switch (block.kind) {
    case 'advise_only':
      return t(
        'aiWork.block.advise',
        'This work only gives advice. Decide each finding on its own page.'
      )
    case 'decided':
      return t('aiWork.block.decided', 'Nothing waits here any more.')
    case 'cannot_tell':
      return whyLabel(t, group.why)
    case 'per_reason':
      return t(
        'aiWork.block.perReason',
        'This group has many different reasons. Choose one and decide it.'
      )
    case 'open_sample':
      return t(
        'aiWork.block.sample',
        '{count, plural, one {Look at # more example before you decide.} other {Look at # more examples before you decide.}}',
        { count: block.left }
      )
  }
}

function Reasons({
  group,
  value,
  onChange,
}: {
  group: GroupView
  value: string
  onChange: (key: string) => void
}) {
  const { t } = useTranslation()
  return (
    <nav aria-label={t('aiWork.group.reasons', 'Reasons')} className="min-w-0">
      <ul className="bg-card max-h-[32rem] divide-y overflow-y-auto rounded-lg border">
        {(group.reasons ?? []).map((r) => (
          <li key={r.key}>
            <button
              type="button"
              aria-current={r.key === value || undefined}
              onClick={() => onChange(r.key === value ? '' : r.key)}
              className="hover:bg-muted aria-[current=true]:bg-muted flex w-full items-center gap-2 px-3 py-2 text-start text-sm"
            >
              <span
                dir="ltr"
                className="line-clamp-2 min-w-0 flex-1 font-mono text-xs [overflow-wrap:anywhere]"
              >
                <BreakText>
                  {toDisplayText(r.quote, 160) || t('aiWork.group.noQuote', 'Without a quote')}
                </BreakText>
              </span>
              {r.waiting === 0 && (
                <CircleCheck
                  className="text-success size-4 shrink-0"
                  aria-label={t('aiWork.group.decided', 'Decided')}
                />
              )}
              <span className="text-muted-foreground tabular-nums">{formatNumber(r.findings)}</span>
            </button>
          </li>
        ))}
      </ul>
    </nav>
  )
}

/**
 * One finding at a time with what the AI quotes: the examples to open, or every
 * finding of a group that has no examples.
 */
function Sample({
  checkId,
  groupKey,
  reason,
  group,
  onOpened,
}: {
  checkId: string
  groupKey: string
  reason: string
  group: GroupView
  onOpened: (findingId: string) => void
}) {
  const { t } = useTranslation()
  const [at, setAt] = useState(0)
  const examples = group.sample.length > 0
  const total = examples ? group.sample.length : group.total
  const n = Math.max(0, Math.min(at, total - 1))
  // The group itself came with its first page of findings.
  const page = examples ? 1 : Math.floor(n / PAGE) + 1
  const later = useCheckGroup(checkId, page > 1 ? groupKey : null, { reason, page })
  const items: GroupItem[] = examples
    ? group.sample
    : page === 1
      ? group.items
      : (later.data?.items ?? [])
  const item = items[examples ? n : n % PAGE]
  if (group.sample.length + group.items.length === 0) return null
  return (
    <section
      className="min-w-0 space-y-4"
      aria-label={t('aiWork.sample.label', 'Examples to look at')}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-section">
          {examples
            ? t('aiWork.sample.at', 'Example {n} of {total}', { n: n + 1, total })
            : t('aiWork.sample.findingAt', 'Finding {n} of {total}', { n: n + 1, total })}
        </h2>
        <div className="flex gap-2">
          <Button
            type="button"
            variant="outline"
            size="icon"
            disabled={n === 0}
            onClick={() => setAt(n - 1)}
            aria-label={
              examples
                ? t('aiWork.sample.previous', 'Previous example')
                : t('aiWork.sample.previousFinding', 'Previous finding')
            }
          >
            <ChevronLeft aria-hidden />
          </Button>
          <Button
            type="button"
            variant="outline"
            size="icon"
            disabled={n >= total - 1}
            onClick={() => setAt(n + 1)}
            aria-label={
              examples
                ? t('aiWork.sample.next', 'Next example')
                : t('aiWork.sample.nextFinding', 'Next finding')
            }
          >
            <ChevronRight aria-hidden />
          </Button>
        </div>
      </div>
      {later.error && !item ? (
        <ErrorState
          title={t('aiWork.results.group', 'Group')}
          error={later.error}
          onRetry={() => void later.mutate()}
        />
      ) : !item ? (
        <Skeleton className="h-64 w-full rounded-lg" />
      ) : (
        <Example
          key={item.finding_id}
          checkId={checkId}
          findingId={item.finding_id}
          onOpened={onOpened}
        />
      )}
    </section>
  )
}
