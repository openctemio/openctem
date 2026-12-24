'use client'

/**
 * The trial: the person says first what they think of a finding, then sees
 * the AI's answer. The AI's answer is not in this page before that.
 */
import { useRef, useState } from 'react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { Kbd } from '@/features/findings/components/triage/kbd'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageStack } from '@/features/shared/components/page-stack'
import { ProgressCell } from '@/features/shared/components/progress-cell'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatNumber } from '@/lib/app-locale'
import { judgeTrialItem, useTrial } from '../api/use-ai-checks'
import { verdictLabel } from '../lib/kinds'
import type { AICheck, CheckAnswer, Verdict } from '../types'
import { AnswerPanel } from './answer-panel'
import { FindingPanel } from './finding-panel'
import { useChoiceKeys } from './use-choice-keys'

const CHOICES: Verdict[] = ['real', 'likely_false_positive', 'cannot_tell']

export function TrialScreen({
  check,
  onComparing,
}: {
  check: AICheck
  /** True while the person reads the AI's answer to the finding they just judged. */
  onComparing: (comparing: boolean) => void
}) {
  const { t } = useTranslation()
  const { data: items, error, mutate } = useTrial(check.id)
  const [busy, setBusy] = useState(false)
  // Set at once, before the buttons can show it: a second key says nothing.
  const sending = useRef(false)
  // The finding just judged stays until the person goes on.
  const [shown, setShown] = useState<{
    id: string
    mine: Verdict
    answer: CheckAnswer
  } | null>(null)

  const may = check.actions?.includes('judge') ?? false
  const judged = items?.filter((i) => i.judgement).length ?? 0
  const next = items?.find((i) => i.ready && !i.judgement)
  const current = shown?.id ?? next?.finding_id

  const judge = async (judgement: Verdict) => {
    if (!next || shown || sending.current || !may) return
    sending.current = true
    setBusy(true)
    try {
      const answer = await judgeTrialItem(check.id, next.finding_id, judgement)
      onComparing(true)
      setShown({ id: next.finding_id, mine: judgement, answer })
      await mutate()
    } catch (err) {
      toast.error(getErrorMessage(err, t('aiWork.trial.failed', 'Your answer was not saved')))
      void mutate()
    } finally {
      sending.current = false
      setBusy(false)
    }
  }
  const goOn = () => {
    setShown(null)
    onComparing(false)
  }

  useChoiceKeys(
    shown
      ? { Enter: goOn }
      : Object.fromEntries(CHOICES.map((c, i) => [String(i + 1), () => void judge(c)])),
    may
  )

  if (error && !items) {
    return (
      <ErrorState
        title={t('aiWork.trial.name', 'Trial')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (!items) return <Skeleton className="h-64 w-full rounded-lg" />

  return (
    <PageStack>
      <ProgressCell
        parts={[{ value: judged, tone: 'info' }]}
        max={items.length}
        caption={`${formatNumber(judged)} / ${formatNumber(items.length)}`}
        label={t('aiWork.trial.progress', '{done} of {total} looked at', {
          done: formatNumber(judged),
          total: formatNumber(items.length),
        })}
      />
      {!may && (
        <p className="text-muted-foreground text-sm">
          {t(
            'aiWork.trial.notYours',
            'Only the person who gave this work answers here. Results follow after the trial.'
          )}
        </p>
      )}
      {may && current && (
        <>
          {!shown && (
            <div className="bg-background sticky top-0 z-10 space-y-2 py-2">
              <div
                role="group"
                aria-label={t('aiWork.trial.question', 'What do you think of this finding?')}
                className="grid grid-cols-3 gap-2"
              >
                {CHOICES.map((c, i) => (
                  <Button
                    key={c}
                    type="button"
                    variant="outline"
                    disabled={busy}
                    aria-keyshortcuts={String(i + 1)}
                    onClick={() => void judge(c)}
                  >
                    {c === 'likely_false_positive'
                      ? t('aiWork.trial.falsePositive', 'False positive')
                      : verdictLabel(t, c)}
                    <Kbd className="max-sm:hidden">{i + 1}</Kbd>
                  </Button>
                ))}
              </div>
            </div>
          )}
          {shown && (
            <div className="space-y-3" data-testid="ai-check-compare" aria-live="polite">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-semibold">
                  {shown.mine === shown.answer.verdict
                    ? t('aiWork.trial.same', 'You and the AI say the same.')
                    : t('aiWork.trial.differ', 'You: {mine}. The AI: {ai}.', {
                        mine: verdictLabel(t, shown.mine),
                        ai: verdictLabel(t, shown.answer.verdict),
                      })}
                </p>
                <Button type="button" onClick={goOn} aria-keyshortcuts="Enter">
                  {t('aiWork.trial.next', 'Next')}
                </Button>
              </div>
              <AnswerPanel answer={shown.answer} />
            </div>
          )}
          <FindingPanel findingId={current} />
        </>
      )}
      {may && !current && judged < items.length && (
        <p className="text-muted-foreground text-sm" role="status">
          {t(
            'aiWork.trial.waitForAI',
            'The AI is still looking at the others. They appear here when it is done.'
          )}
        </p>
      )}
    </PageStack>
  )
}
