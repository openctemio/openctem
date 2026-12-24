'use client'

/** Before anything is sent: what the work is, what it will take, its limit. */
import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { PageStack } from '@/features/shared/components/page-stack'
import { formatNumber } from '@/lib/app-locale'
import { useCanMutate } from '@/lib/permissions'
import { leftOutLabel } from '../lib/kinds'
import { roughTime, timeDetail } from '../lib/time-left'
import type { AICheck, CheckLevel } from '../types'
import { FactRow, Facts } from './facts'
import { LevelChoice } from './level-choice'
import { NoFalsePositiveNote } from './no-false-positive'
import { TokenShortage } from './token-shortage'

/** Room above the estimate, in round thousands. */
export function suggestedLimit(tokens: number): number {
  return Math.max(10_000, Math.ceil((tokens * 1.2) / 1_000) * 1_000)
}

export function ReadyScreen({
  check,
  busy,
  onStart,
}: {
  check: AICheck
  busy: boolean
  onStart: (settings: { level: CheckLevel; limit_tokens: number }) => void
}) {
  const { t } = useTranslation()
  const canChange = useCanMutate('PUT /api/v1/organization/settings/ai')
  const { counts, estimate } = check
  const [level, setLevel] = useState<CheckLevel>(check.level)
  const [typed, setTyped] = useState<string | null>(null)
  const limit =
    typed === null
      ? check.limit_tokens || suggestedLimit(estimate?.tokens ?? 0)
      : Number(typed.replace(/[^0-9]/g, ''))
  const reasons = Object.entries(counts.left_out_reasons ?? {}).filter(([, n]) => n > 0)
  const asked = counts.total - counts.left_out
  const may = check.actions?.includes('start') ?? false

  return (
    <PageStack>
      <Facts>
        <FactRow
          label={t('aiWork.ready.findings', 'Findings to look at')}
          detail={
            reasons.length > 0
              ? t('aiWork.ready.leftOut', 'Left out: {list}', {
                  list: reasons
                    .map(([reason, n]) => `${formatNumber(n)} ${leftOutLabel(t, reason)}`)
                    .join(', '),
                })
              : undefined
          }
        >
          {formatNumber(asked)}
        </FactRow>
        {estimate && (
          <FactRow
            label={t('aiWork.ready.estimate', 'About')}
            detail={t(
              'aiWork.ready.estimateHint',
              'Findings that are the same are asked once. The trial corrects this number.'
            )}
          >
            {t(
              'aiWork.ready.estimateValue',
              '{tokens, plural, one {# token} other {# tokens}}, {questions, plural, one {# question} other {# questions}}',
              {
                tokens: estimate.tokens,
                questions: estimate.questions,
              }
            )}
          </FactRow>
        )}
        <FactRow label={t('aiWork.time.label', 'Time it takes')} detail={timeDetail(t, check)}>
          {check.time?.seconds_left == null
            ? t('aiWork.time.byTrial', 'The trial measures it')
            : roughTime(t, check.time.seconds_left)}
        </FactRow>
        {estimate?.budget_left !== undefined && (
          <FactRow label={t('aiWork.ready.budget', 'Left for AI this month')}>
            {t('aiWork.tokens', '{count, plural, one {# token} other {# tokens}}', {
              count: estimate.budget_left,
            })}
          </FactRow>
        )}
        <FactRow
          label={t('aiWork.ready.sees', 'What the AI sees')}
          detail={t(
            'aiWork.ready.seesHint',
            'The text and the evidence of each finding, as far as your AI settings allow.'
          )}
        >
          {canChange ? (
            <Link href="/settings/ai" className="underline">
              {t('aiWork.ready.settings', 'AI settings')}
            </Link>
          ) : (
            t('aiWork.ready.settings', 'AI settings')
          )}
        </FactRow>
      </Facts>
      <NoFalsePositiveNote check={check} />
      {/* The limit is set right below, so only the month is said here. */}
      <TokenShortage estimate={estimate && { ...estimate, limit_short: 0 }} />
      {may && (
        <div className="max-w-xl space-y-4">
          <LevelChoice value={level} onChange={setLevel} />
          <div className="space-y-2">
            <Label htmlFor="ai-check-limit">
              {t('aiWork.ready.limit', 'Stop when this many tokens are used')}
            </Label>
            <Input
              id="ai-check-limit"
              inputMode="numeric"
              value={typed ?? formatNumber(limit)}
              onChange={(e) => setTyped(e.target.value)}
              aria-invalid={limit <= 0 || undefined}
            />
          </div>
          <Button
            type="button"
            disabled={busy || limit <= 0 || asked === 0}
            onClick={() => onStart({ level, limit_tokens: limit })}
          >
            {t('aiWork.ready.start', 'Try 50 findings first')}
          </Button>
        </div>
      )}
    </PageStack>
  )
}
