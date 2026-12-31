'use client'

/**
 * The finding's last AI triage as an advisory card; above it why a newer one
 * failed. AI never decides:
 * when the model thinks the finding is a false positive, "Apply" only opens
 * the false positive request; the person writes the reason and sends it. The
 * text is the model's output: untrusted, rendered as text.
 */

import { Sparkles } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { AnswerBody } from '@/features/ai-checks/components/answer-panel'
import { FailedTriageNotice } from '@/features/ai-triage/components/failed-triage-notice'
import { FindingAiJob } from '@/features/ai-triage/components/finding-ai-job'
import { useLiveTriage } from '@/features/ai-triage/hooks/use-live-triage'
import { shownTriage } from '@/features/ai-triage/lib/last-answer'
import { AnswerStands } from '@/features/ai-triage/components/answer-stands'
import { AnswerNotes } from '@/features/ai-triage/components/answer-notes'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { toDisplayText } from '@/lib/untrusted-text'
import { formatRate } from '@/lib/format-metric'

/** From this likelihood the card suggests a false positive request. */
export const AI_FP_SUGGESTION_MIN = 0.6

export function TriageAiCard({
  findingId,
  canRequest,
  onApplyFalsePositive,
}: {
  findingId: string
  canRequest: boolean
  /** Opens the false positive request. The person writes the reason. */
  onApplyFalsePositive: () => void
}) {
  const { t } = useTranslation()
  // No request without the module (and the hook sends none without ai_triage:read).
  const enabled = useModuleEnabled('ai_triage')
  const { data: latest } = useLiveTriage(enabled ? findingId : null)
  const { answer: data, failedTry } = shownTriage(latest)
  if (!data) {
    if (failedTry) {
      return <FailedTriageNotice findingId={findingId} run={failedTry} earlierAnswer={false} />
    }
    return enabled ? <FindingAiJob findingId={findingId} /> : null
  }
  const fpLikelihood = data.falsePositiveLikelihood ?? 0
  // The answer decides where there is one; older results have only a likelihood.
  const suggestsFp = data.answer
    ? data.answer.verdict === 'likely_false_positive'
    : fpLikelihood >= AI_FP_SUGGESTION_MIN
  return (
    <section
      aria-labelledby="triage-ai-title"
      className="space-y-2 rounded-md bg-muted/50 p-4"
      data-testid="triage-ai-card"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="triage-ai-title" className="flex items-center gap-1.5 text-sm font-medium">
          <Sparkles className="h-4 w-4" aria-hidden />
          {t('findings.triageMode.ai.title', 'AI suggestion, advisory')}
        </h3>
        <span className="text-xs text-muted-foreground">
          {t(
            'findings.triageMode.ai.policy',
            'Model and data policy are set by your organization.'
          )}
        </span>
      </div>
      <FindingAiJob findingId={findingId} />
      {failedTry && <FailedTriageNotice findingId={findingId} run={failedTry} earlierAnswer />}
      {data.summary && (
        <p dir="auto" className="line-clamp-4 text-sm [unicode-bidi:isolate]">
          {toDisplayText(data.summary, 1000)}
        </p>
      )}
      {data.answer ? (
        <AnswerBody answer={data.answer} />
      ) : (
        <p className="text-sm font-medium">
          {suggestsFp
            ? t(
                'findings.triageMode.ai.suggestsFp',
                'Suggests: request false positive ({likelihood} likely).',
                { likelihood: formatRate(fpLikelihood) }
              )
            : t(
                'findings.triageMode.ai.suggestsReal',
                'Suggests: likely real. Confirm if you agree.'
              )}
        </p>
      )}
      <AnswerNotes result={data} />
      {latest && <AnswerStands findingId={findingId} answer={data} result={latest} />}
      {suggestsFp && (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!canRequest}
            onClick={() => onApplyFalsePositive()}
          >
            {t('findings.triageMode.ai.apply', 'Apply suggestion')}
          </Button>
          <span className="text-xs text-muted-foreground">
            {t('findings.triageMode.ai.applyHint', 'You write the reason in the request form.')}
          </span>
        </div>
      )}
    </section>
  )
}
