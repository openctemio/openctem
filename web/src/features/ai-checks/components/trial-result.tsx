'use client'

/** How often the person and the AI agree, by kind, and what may go on. */
import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageStack } from '@/features/shared/components/page-stack'
import { TonePill, type PillTone } from '@/features/shared/components/tone-pill'
import { formatNumber } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { useTrial, useTrialSummary } from '../api/use-ai-checks'
import { mayInclude, runnableKinds } from '../lib/decide'
import { kindLabel, verdictLabel } from '../lib/kinds'
import type { AICheck, TrialKind } from '../types'
import { TokenShortage } from './token-shortage'

const SAYS: Record<string, { tone: PillTone; key: string; text: string }> = {
  good: { tone: 'success', key: 'aiWork.result.good', text: 'Passed' },
  bad: { tone: 'warning', key: 'aiWork.result.bad', text: 'Not passed, the AI leaves it out' },
  too_little: { tone: 'muted', key: 'aiWork.result.tooLittle', text: 'Too few to say' },
}

export function TrialResult({
  check,
  busy,
  onRun,
  onEnlarge,
}: {
  check: AICheck
  busy: boolean
  onRun: (kinds: string[]) => void
  onEnlarge: (kind: string) => void
}) {
  const { t } = useTranslation()
  const { data: summary, error, mutate } = useTrialSummary(check.id)
  const { data: items } = useTrial(check.id)
  const [chosen, setChosen] = useState<string[]>([])
  if (error && !summary) {
    return (
      <ErrorState
        title={t('aiWork.result.title', 'Result of the trial')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (!summary) return <Skeleton className="h-64 w-full rounded-lg" />

  const actions = check.actions ?? []
  const go = runnableKinds(summary.kinds, chosen)
  const differ = (items ?? []).filter((i) => i.judgement && i.answer && i.judgement !== i.answer)
  const pick = (kind: string, on: boolean) =>
    setChosen((all) => (on ? [...all, kind] : all.filter((k) => k !== kind)))

  return (
    <PageStack>
      <ul className="bg-card divide-y rounded-lg border">
        {summary.kinds.map((k: TrialKind) => (
          <li
            key={k.kind}
            className="flex flex-wrap items-center gap-x-8 gap-y-2 px-4 py-3 lg:grid lg:grid-cols-[minmax(0,1fr)_12rem_12rem_17rem]"
          >
            <div className="min-w-0 flex-1 basis-48">
              <p className="text-sm font-semibold">{kindLabel(t, k.kind)}</p>
              {k.left !== undefined && (
                <p className="text-muted-foreground text-xs">
                  {t(
                    'aiWork.result.left',
                    '{count, plural, one {# finding} other {# findings}} left',
                    {
                      count: k.left,
                    }
                  )}
                </p>
              )}
            </div>
            <p className="text-sm tabular-nums">
              {t('aiWork.result.agree', 'Same as you: {agree} of {judged}', {
                agree: formatNumber(k.agree),
                judged: formatNumber(k.compared),
              })}
              {k.cannot_tell > 0 && (
                <span className="text-muted-foreground block text-xs">
                  {t('aiWork.result.cannotTell', 'Cannot tell: {count}', {
                    count: formatNumber(k.cannot_tell),
                  })}
                </span>
              )}
            </p>
            <p className="text-sm tabular-nums">
              {t('aiWork.result.butReal', 'Real ones called false: {count}', {
                count: formatNumber(k.but_real),
              })}
            </p>
            {k.says === 'none_false' ? (
              <p className="text-sm">
                {t(
                  'aiWork.result.calledNothingFalse',
                  'The AI called none of these a false positive'
                )}
              </p>
            ) : (
              <TonePill tone={SAYS[k.says].tone} label={t(SAYS[k.says].key, SAYS[k.says].text)} />
            )}
            {mayInclude(k) && k.left !== 0 && actions.includes('run') && (
              <div className="col-span-full flex basis-full flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={chosen.includes(k.kind)}
                    onCheckedChange={(v) => pick(k.kind, v === true)}
                  />
                  {t('aiWork.result.include', 'Let the AI do them anyway')}
                </label>
                {k.says === 'too_little' && actions.includes('enlarge') && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    onClick={() => onEnlarge(k.kind)}
                  >
                    {t('aiWork.result.enlarge', 'Try 10 more')}
                  </Button>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
      <p className="text-muted-foreground text-sm">
        {t(
          'aiWork.result.rule',
          'A kind passes when at least 90% are the same as you said and the AI calls no real Critical or High finding false.'
        )}
      </p>
      {summary.mostly_cannot_tell && (
        <p className="text-sm">
          {t(
            'aiWork.result.mostlyCannotTell',
            'For most of them the AI cannot tell. The findings have too little evidence, or your AI settings send too little of it.'
          )}
        </p>
      )}
      {actions.includes('run') && <TokenShortage estimate={check.estimate} />}
      {actions.includes('run') && (
        <div className="space-y-2">
          <Button
            type="button"
            disabled={busy || go.kinds.length === 0}
            onClick={() => onRun(go.kinds)}
          >
            {t('aiWork.result.run', 'Go on with the next 500')}
          </Button>
          <p className="text-muted-foreground text-sm">
            {go.kinds.length === 0
              ? t('aiWork.result.none', 'No kind has passed, so there is nothing to go on with.')
              : t(
                  'aiWork.result.runHint',
                  'After 500 the AI waits until you have looked at its answers.'
                )}
          </p>
        </div>
      )}
      {differ.length > 0 && (
        <section className="space-y-2" aria-labelledby="ai-check-differ">
          <h2 id="ai-check-differ" className="text-section">
            {t('aiWork.result.differ', 'Where you and the AI differ')}
          </h2>
          <ul className="bg-card divide-y rounded-lg border">
            {differ.map((i) => (
              <li
                key={i.finding_id}
                className="flex flex-wrap justify-between gap-x-6 gap-y-1 px-4 py-3 text-sm"
              >
                <Link
                  href={`/findings/${encodeURIComponent(i.finding_id)}`}
                  className="min-w-0 font-medium hover:underline"
                >
                  <span dir="auto">{toDisplayText(i.title, 200)}</span>
                </Link>
                <span className="text-muted-foreground">
                  {t('aiWork.trial.differ', 'You: {mine}. The AI: {ai}.', {
                    mine: verdictLabel(t, i.judgement ?? 'cannot_tell'),
                    ai: verdictLabel(t, i.answer ?? 'cannot_tell'),
                  })}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </PageStack>
  )
}
