'use client'

/** The work as it goes on, and its report at the end. */
import type { ReactNode } from 'react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PageStack } from '@/features/shared/components/page-stack'
import { Meter } from '@/features/shared/components/meter'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { formatNumber } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { leftOutLabel } from '../lib/kinds'
import { isWorking, timeDetail, timeLeft } from '../lib/time-left'
import type { AICheck } from '../types'
import { FactRow, Facts } from './facts'
import { FirstPart } from './first-part'

/** The findings at the model now: only what the server told. */
function Asked({ check }: { check: AICheck }) {
  const { t } = useTranslation()
  if (check.state === 'done' || check.state === 'stopped') return null
  const now = check.now ?? []
  const asking = check.counts.asking ?? now.length
  const speed = check.per_minute ?? 0
  if (asking === 0 && speed === 0) return null
  const heading =
    asking === 0
      ? t(
          'aiWork.progress.speed',
          '{speed, plural, one {About # answer a minute} other {About # answers a minute}}',
          { speed }
        )
      : speed === 0
        ? t(
            'aiWork.progress.askingNow',
            '{count, plural, one {Being asked: # finding} other {Being asked: # findings}}',
            { count: asking }
          )
        : t(
            'aiWork.progress.askingNowSpeed',
            '{count, plural, one {Being asked: # finding} other {Being asked: # findings}}, {speed, plural, one {about # answer a minute} other {about # answers a minute}}',
            { count: asking, speed }
          )
  return (
    <div className="space-y-2 text-sm">
      <p>{heading}</p>
      {now.length > 0 && (
        <ul aria-label={heading} className="space-y-1">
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
      {now.length > 0 && asking > now.length && (
        <p className="text-muted-foreground text-xs">
          {t(
            'aiWork.progress.more',
            '{count, plural, one {and # more finding} other {and # more findings}}',
            { count: asking - now.length }
          )}
        </p>
      )}
    </div>
  )
}

export function ProgressScreen({
  check,
  mainAction = true,
  actions,
}: {
  check: AICheck
  /** Looking at the answers is the page's one main action (false: another one is). */
  mainAction?: boolean
  /** What can be pressed now: always at the end of the first row. */
  actions?: ReactNode
}) {
  const { t } = useTranslation()
  const { counts } = check
  const verdicts = counts.verdicts ?? {}
  const asked = counts.total - counts.left_out
  const unsure = verdicts.cannot_tell ?? 0
  const reasons = Object.entries(counts.left_out_reasons ?? {}).filter(([, n]) => n > 0)
  // Answered, those the AI cannot tell among them, and those that failed for
  // good: the two rows below add up to it.
  const done = counts.answered + counts.failed
  const doneOf = t('aiWork.progress.done', 'Findings done: {done} of {total}', {
    done: formatNumber(done),
    total: formatNumber(asked),
  })
  const basis = timeDetail(t, check)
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
        <div data-slot="ai-work-head" className="flex items-center justify-between gap-3">
          <p className="min-w-0 text-sm">{doneOf}</p>
          {actions && <div className="flex flex-wrap justify-end gap-2">{actions}</div>}
        </div>
        <Meter value={done} max={asked} label={doneOf} />
        {isWorking(check) && !check.hours_open_at && (
          <p className="text-sm" role="status" title={basis} data-testid="ai-check-time">
            {timeLeft(t, check)}
            {basis && <span className="sr-only"> {basis}</span>}
          </p>
        )}
        <p className="text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 text-xs">
          <span>
            {t('aiWork.progress.used', 'Tokens used: {used} of {limit}', {
              used: n(check.used_tokens),
              limit: n(check.limit_tokens),
            })}
          </span>
          {check.last_answer_at && check.state !== 'done' && check.state !== 'stopped' && (
            <span>
              {t('aiWork.progress.lastAnswer', 'Last answer')}{' '}
              <RelativeTime date={check.last_answer_at} past />
            </span>
          )}
        </p>
        <Asked check={check} />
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
            detail={
              // One reason: its number is the figure above.
              reasons.length === 1
                ? leftOutLabel(t, reasons[0][0])
                : reasons
                    .map(([reason, count]) => `${n(count)} ${leftOutLabel(t, reason)}`)
                    .join(', ')
            }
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
