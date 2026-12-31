'use client'

/**
 * What the AI says of this finding, at the top of Overview and nowhere else:
 * the answer in words and one sentence, whose AI it is, and "Keep it as it
 * is"; the reasons, the evidence and the scores open below. Above it the open
 * run, and why a newer one brought no answer.
 *
 * Read from the AI triage endpoint, not from the first page of activities:
 * twenty newer comments must not hide the answer. All of it is text of a model
 * about scanner output: untrusted, rendered as text.
 */
import { Bot } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'
import { AnswerBody } from '@/features/ai-checks/components/answer-panel'
import { answerWords } from '@/features/ai-checks/lib/question-words'
import { useTriageResult } from '@/features/ai-triage/api'
import { AnswerMadeWith } from '@/features/ai-triage/components/answer-made-with'
import { AnswerNotes } from '@/features/ai-triage/components/answer-notes'
import { AnswerStands } from '@/features/ai-triage/components/answer-stands'
import { FailedTriageNotice } from '@/features/ai-triage/components/failed-triage-notice'
import { FindingAiJob } from '@/features/ai-triage/components/finding-ai-job'
import { shownTriage } from '@/features/ai-triage/lib/last-answer'
import type { AITriageResult } from '@/features/ai-triage/types'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { AIBadge } from '@/features/shared/components/ai-badge'
import {
  DetailDisclosure,
  DetailField,
  DetailFieldGrid,
  DetailSection,
} from '@/features/shared/components/detail-sheet'
import { formatDate } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { formatRate } from '@/lib/format-metric'

function formatTime(iso: string): string {
  return formatDate(new Date(iso), {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** The model's scores: suggestions, never the finding's own values. */
function Scores({ answer }: { answer: AITriageResult }) {
  const { t } = useTranslation()
  const { riskScore, severityAssessment, falsePositiveLikelihood } = answer
  return (
    <DetailFieldGrid className="sm:grid-cols-3">
      <DetailField label={t('findings.overviewTab.riskScore', 'Risk score')}>
        {riskScore !== undefined ? (
          <span className={cn('tabular-nums', riskScore >= 70 && 'font-medium text-destructive')}>
            {riskScore} / 100
          </span>
        ) : null}
      </DetailField>
      <DetailField label={t('findings.overviewTab.riskLevel', 'Risk level')}>
        {severityAssessment
          ? t(`findings.overviewTab.level.${severityAssessment}`, severityAssessment)
          : null}
      </DetailField>
      <DetailField
        label={t('findings.overviewTab.falsePositiveLikelihood', 'False-positive likelihood')}
      >
        {falsePositiveLikelihood !== undefined ? (
          <span className="tabular-nums">{formatRate(falsePositiveLikelihood)}</span>
        ) : null}
      </DetailField>
    </DetailFieldGrid>
  )
}

export function FindingAIAnswer({ findingId, severity }: { findingId: string; severity: string }) {
  const { t } = useTranslation()
  const aiOn = useModuleEnabled('ai_triage')
  // Not sent for a person who may not read it.
  const { data: latest } = useTriageResult(findingId)
  const { answer, failedTry } = shownTriage(latest)
  const said = answer?.answer
  const words =
    answer &&
    said &&
    answerWords(t, {
      verdict: said.verdict,
      needs_look: latest?.needsLook,
      suggested_severity: answer.severityAssessment,
      finding: { severity },
    })
  const sentence = toDisplayText(answer?.summary || said?.reasons?.[0]?.text || '', 1000)

  return (
    <>
      {aiOn && <FindingAiJob findingId={findingId} />}
      {(answer || failedTry) && (
        <DetailSection
          id="ai-answer"
          title={t('findings.overviewTab.aiAnalysis', "The AI's answer")}
          icon={Bot}
          actions={
            answer && (
              <span className="flex items-center gap-2 text-xs text-muted-foreground">
                <AIBadge source="ai_builtin" />
                {formatTime(answer.completedAt ?? answer.createdAt)}
              </span>
            )
          }
        >
          <div className="space-y-2">
            {failedTry && (
              <FailedTriageNotice
                run={failedTry}
                earlierAnswer={answer !== null}
                findingId={findingId}
              />
            )}
            {words && <p className="text-sm font-semibold">{words}</p>}
            {sentence && (
              <p dir="auto" className="text-sm leading-relaxed [unicode-bidi:isolate]">
                {sentence}
              </p>
            )}
            {answer && <AnswerNotes result={answer} />}
            {answer && latest && (
              <AnswerStands findingId={findingId} answer={answer} result={latest} />
            )}
            {answer && (
              <DetailDisclosure summary={t('findings.overviewTab.aiWhy', 'See why')}>
                <div className="mt-3 space-y-4">
                  {said && <AnswerBody answer={said} heading={false} />}
                  <Scores answer={answer} />
                </div>
              </DetailDisclosure>
            )}
            <AnswerMadeWith settings={answer?.settings} />
          </div>
        </DetailSection>
      )}
    </>
  )
}
