'use client'

/** The work as it goes on, and its report at the end. */
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PageStack } from '@/features/shared/components/page-stack'
import { Meter } from '@/features/shared/components/meter'
import { formatNumber } from '@/lib/app-locale'
import { leftOutLabel } from '../lib/kinds'
import { isWorking, timeSentence } from '../lib/time-left'
import type { AICheck } from '../types'
import { FactRow, Facts } from './facts'
import { FirstPart } from './first-part'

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
      className="text-sm underline"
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
        <p className="text-muted-foreground text-xs">
          {t('aiWork.progress.used', 'Tokens used: {used} of {limit}', {
            used: n(check.used_tokens),
            limit: n(check.limit_tokens),
          })}
        </p>
        {isWorking(check) && (
          <p className="text-sm" role="status" data-testid="ai-check-time">
            {timeSentence(t, check)}
          </p>
        )}
      </div>
      <Facts>
        <FactRow
          label={t('aiWork.progress.forYou', 'Answers for you to look at')}
          detail={t('aiWork.progress.forYouHint', '{fp} likely false positive, {real} real', {
            fp: n(verdicts.likely_false_positive ?? 0),
            real: n(verdicts.real ?? 0),
          })}
        >
          <span className="flex items-center gap-3">
            {n((verdicts.likely_false_positive ?? 0) + (verdicts.real ?? 0))}
            <Button asChild size="sm" variant={mainAction ? 'default' : 'outline'}>
              <Link href={results}>{t('aiWork.progress.look', 'Look at them')}</Link>
            </Button>
          </span>
        </FactRow>
        <FactRow
          label={t('aiWork.progress.stuck', 'No answer to use')}
          detail={t(
            'aiWork.progress.stuckHint',
            '{unsure} the AI cannot tell, {failed} without an answer',
            { unsure: n(unsure), failed: n(counts.failed) }
          )}
        >
          <span className="flex items-center gap-3">
            {n(unsure + counts.failed)}
            {counts.failed > 0 && without}
          </span>
        </FactRow>
        {reasons.length > 0 && (
          <FactRow
            label={t('aiWork.progress.leftOut', 'Left out')}
            detail={reasons
              .map(([reason, count]) => `${n(count)} ${leftOutLabel(t, reason)}`)
              .join(', ')}
          >
            <span className="flex items-center gap-3">
              {n(counts.left_out)}
              {counts.failed === 0 && without}
            </span>
          </FactRow>
        )}
      </Facts>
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
