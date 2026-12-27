'use client'

/** The work as it goes on, and its report at the end. */
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PageStack } from '@/features/shared/components/page-stack'
import { Meter } from '@/features/shared/components/meter'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { formatNumber } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { leftOutLabel } from '../lib/kinds'
import { isWorking, timeSentence } from '../lib/time-left'
import type { AICheck } from '../types'
import { FactRow, Facts } from './facts'
import { FirstPart } from './first-part'

/** What happens at the moment: only what the server told. */
function Moving({ check }: { check: AICheck }) {
  const { t } = useTranslation()
  if (check.state === 'done' || check.state === 'stopped') return null
  const { asking, in_line } = check.counts
  const now = check.now ?? []
  const atModel = t('aiWork.progress.nowList', 'Being asked, no answer yet')
  return (
    <div className="space-y-2 text-sm">
      <p className="flex flex-wrap gap-x-4 gap-y-1">
        {asking !== undefined && in_line !== undefined && asking + in_line > 0 && (
          <>
            <span>
              {t('aiWork.progress.asking', 'Being asked now: {count}', {
                count: formatNumber(asking),
              })}
            </span>
            <span>
              {t('aiWork.progress.inLine', 'In line: {count}', { count: formatNumber(in_line) })}
            </span>
          </>
        )}
        {!!check.per_minute && (
          <span>
            {t(
              'aiWork.progress.speed',
              '{count, plural, one {About # answer a minute.} other {About # answers a minute.}}',
              { count: check.per_minute }
            )}
          </span>
        )}
        {check.last_answer_at && (
          <span className="text-muted-foreground">
            {t('aiWork.progress.lastAnswer', 'Last answer')}{' '}
            <RelativeTime date={check.last_answer_at} past />
          </span>
        )}
      </p>
      {now.length > 0 && <p className="text-muted-foreground text-xs">{atModel}</p>}
      {now.length > 0 && (
        <ul aria-label={atModel} className="space-y-1">
          {now.map((f) => (
            <li key={f.finding_id} className="flex min-w-0 items-baseline gap-2">
              <Link
                href={`/findings/${encodeURIComponent(f.finding_id)}`}
                className="min-w-0 truncate underline"
                dir="auto"
              >
                {toDisplayText(f.title, 160)}
              </Link>
              <RelativeTime
                date={f.since}
                past
                className="text-muted-foreground shrink-0 text-xs"
              />
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function ProgressScreen({
  check,
  mainAction = true,
}: {
  check: AICheck
  /** Looking at the answers is the page's one main action (false: another one is). */
  mainAction?: boolean
}) {
  const { t } = useTranslation()
  const { counts } = check
  const verdicts = counts.verdicts ?? {}
  const asked = counts.total - counts.left_out
  const unsure = verdicts.cannot_tell ?? 0
  const reasons = Object.entries(counts.left_out_reasons ?? {}).filter(([, n]) => n > 0)
  const results = `/ai-work/${encodeURIComponent(check.id)}/results`
  const n = formatNumber
  const without = (
    <Link
      href={`/ai-work/${encodeURIComponent(check.id)}/unanswered`}
      className="block text-sm underline"
    >
      {t('aiWork.progress.showThem', 'Show those without an answer')}
    </Link>
  )

  return (
    <PageStack>
      <div className="bg-card space-y-3 rounded-lg border p-4">
        <p className="text-sm">
          {t('aiWork.progress.done', 'Findings done: {done} of {total}', {
            done: n(counts.answered),
            total: n(asked),
          })}
        </p>
        <Meter
          value={counts.answered}
          max={asked}
          label={t('aiWork.progress.done', 'Findings done: {done} of {total}', {
            done: n(counts.answered),
            total: n(asked),
          })}
        />
        {isWorking(check) && !check.hours_open_at && (
          <p className="text-sm" role="status" data-testid="ai-check-time">
            {timeSentence(t, check)}
          </p>
        )}
        <p className="text-muted-foreground text-xs">
          {t('aiWork.progress.used', 'Tokens used: {used} of {limit}', {
            used: n(check.used_tokens),
            limit: n(check.limit_tokens),
          })}
        </p>
        <Moving check={check} />
      </div>
      <Facts>
        <FactRow
          label={t('aiWork.progress.forYou', 'Answers for you to look at')}
          detail={t('aiWork.progress.forYouHint', '{fp} likely false positive, {real} real', {
            fp: n(verdicts.likely_false_positive ?? 0),
            real: n(verdicts.real ?? 0),
          })}
          action={
            <Button asChild size="sm" variant={mainAction ? 'default' : 'outline'}>
              <Link href={results}>{t('aiWork.progress.look', 'Look at them')}</Link>
            </Button>
          }
        >
          {n((verdicts.likely_false_positive ?? 0) + (verdicts.real ?? 0))}
        </FactRow>
        <FactRow
          label={t('aiWork.progress.stuck', 'No answer to use')}
          detail={t(
            'aiWork.progress.stuckHint',
            '{unsure} the AI cannot tell, {failed} without an answer',
            { unsure: n(unsure), failed: n(counts.failed) }
          )}
        >
          {n(unsure + counts.failed)}
        </FactRow>
        {reasons.length > 0 && (
          <FactRow
            label={t('aiWork.progress.leftOut', 'Left out')}
            detail={reasons
              .map(([reason, count]) => `${n(count)} ${leftOutLabel(t, reason)}`)
              .join(', ')}
          >
            {n(counts.left_out)}
          </FactRow>
        )}
      </Facts>
      {counts.failed + counts.left_out > 0 && without}
      <FirstPart rows={check.looked_at ?? []} />
      <p className="text-muted-foreground text-sm">
        {t(
          'aiWork.progress.free',
          'The AI closes nothing. You can decide any finding at any time; your decision stays.'
        )}
      </p>
    </PageStack>
  )
}
