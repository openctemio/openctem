'use client'

/**
 * The AI's answer about a finding, in one place: under "Why it matters" on the
 * Overview tab. Folded it is one line, so that the fix and its proof stay in
 * view; "Show reasons" opens the rest in place. It says that the AI is working, what it answered or why it
 * brought none, and whether it suggests another severity than the finding has.
 * A suggestion changes nothing: a person keeps the severity or changes it
 * through the normal dialog, with its rights, reason and approval.
 */

import { useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown, CircleAlert, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useTranslation } from '@/context/i18n-provider'
import { useTriageResult } from '@/features/ai-triage/api'
import { FailedTriageNotice } from '@/features/ai-triage/components/failed-triage-notice'
import { shownTriage } from '@/features/ai-triage/lib/last-answer'
import { AIBadge } from '@/features/shared/components/ai-badge'
import { DetailField, DetailFieldGrid } from '@/features/shared/components/detail-sheet'
import { formatDate } from '@/lib/app-locale'
import { useCanMutate } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import type { FindingTriage } from '../../hooks/use-finding-triage'
import type { AISeveritySuggestion } from '../../hooks/use-ai-severity-suggestion'
import { isTriageLocked } from '../../lib/finding-detail'
import type { FindingDetail } from '../../types'
import {
  FindingAIReviewSection,
  STATE_FALLBACK,
  useFindingAIReview,
} from './finding-ai-review-section'

/** The last completed AI triage of the finding (its own endpoint). */
interface AITriageSummaryData {
  riskScore?: number
  riskLevel?: string
  /** 0-1: how likely the model thinks the finding is a false positive. */
  falsePositiveLikelihood?: number
  recommendation?: string
  createdAt: string
}

/** How likely the model thinks the finding is a false positive (a suggestion). */
function AIFalsePositiveLikelihood({ data }: { data: AITriageSummaryData }) {
  if (data.falsePositiveLikelihood === undefined) return null
  return <span className="tabular-nums">{Math.round(data.falsePositiveLikelihood * 100)}%</span>
}

function formatTime(iso: string): string {
  return formatDate(new Date(iso), {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** What tells that the person went on with something else. */
const MOVED_ON = ['wheel', 'touchmove', 'keydown', 'pointerdown'] as const

/**
 * Brings `ref` into view when the run that was going ends, unless the person
 * scrolled, clicked or typed since it began. (On another tab of the page this
 * is not mounted, so nothing moves there either.)
 */
function useShowWhenDone(running: boolean, ref: React.RefObject<HTMLDivElement | null>) {
  const movedOn = useRef(false)
  const wasRunning = useRef(false)
  useEffect(() => {
    if (!running) {
      if (wasRunning.current && !movedOn.current && !document.hidden) {
        ref.current?.scrollIntoView?.({ block: 'nearest' })
      }
      wasRunning.current = false
      return
    }
    wasRunning.current = true
    movedOn.current = false
    const mark = () => {
      movedOn.current = true
    }
    for (const e of MOVED_ON) window.addEventListener(e, mark, { passive: true })
    return () => {
      for (const e of MOVED_ON) window.removeEventListener(e, mark)
    }
  }, [running, ref])
}

interface FindingAIAnswerProps {
  finding: FindingDetail
  triage: Pick<FindingTriage, 'severity' | 'changeSeverity'>
  suggestion: AISeveritySuggestion | null
  /** Someone asked to see the answer (the Severity line, the activity panel). */
  reveal?: boolean
  onRevealed?: () => void
}

export function FindingAIAnswer({
  finding,
  triage,
  suggestion,
  reveal,
  onRevealed,
}: FindingAIAnswerProps) {
  const { t } = useTranslation()
  const ref = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  // Read from the AI triage endpoint, not from the first page of activities:
  // twenty newer comments must not hide the analysis. Not requested without
  // ai_triage:read (the hook sends no request then).
  const { data: result } = useTriageResult(finding.id)
  const { answer, failedTry } = shownTriage(result)
  const running = result?.status === 'pending' || result?.status === 'processing'
  const review = useFindingAIReview(finding.id)
  useShowWhenDone(running, ref)

  useEffect(() => {
    if (!reveal) return
    setOpen(true)
    ref.current?.scrollIntoView?.({ block: 'start' })
    ref.current?.focus({ preventScroll: true })
    onRevealed?.()
  }, [reveal, onRevealed])

  const data: AITriageSummaryData | null = useMemo(() => {
    if (!answer) return null
    return {
      riskScore: answer.riskScore,
      riskLevel: answer.severityAssessment,
      falsePositiveLikelihood: answer.falsePositiveLikelihood,
      recommendation: answer.summary,
      createdAt: answer.completedAt ?? answer.createdAt,
    }
  }, [answer])

  if (!data && !failedTry && !running && !review) return null

  const differs = suggestion ? severityDiffers(t, finding, triage.severity, suggestion) : null
  // The one thing to know now: that it works, that it failed, what it says.
  let words: string
  if (running)
    words = t(
      'findings.aiAnswer.running',
      'The AI is working on this finding. You can leave this page: the answer will be here.'
    )
  else if (failedTry)
    words = data
      ? t('findings.aiAnswer.newerFailed', 'A newer AI triage failed. The last answer is kept.')
      : t('findings.aiAnswer.failed', 'AI triage failed. There is no answer.')
  else if (differs) words = differs
  else if (data) words = data.recommendation || t('findings.aiAnswer.done', 'The AI has answered.')
  else words = t(`findings.aiReview.state.${review!.state}`, STATE_FALLBACK[review!.state])
  const hasMore = !!data || !!failedTry || !!review

  return (
    <Collapsible open={open} onOpenChange={setOpen} asChild>
      <section
        ref={ref}
        tabIndex={-1}
        aria-label={t('findings.overviewTab.aiAnalysis', 'AI analysis')}
        data-slot="finding-ai-answer"
        className="min-w-0 scroll-mt-4 rounded-lg border outline-none"
      >
        {/* One line of 44 px on a desktop; on a phone the words may wrap. */}
        <div
          data-slot="ai-answer-line"
          className="flex min-h-10 flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1 sm:h-11 sm:flex-nowrap"
        >
          {running ? (
            <Loader2 className="size-4 shrink-0 animate-spin text-muted-foreground" aria-hidden />
          ) : failedTry ? (
            <CircleAlert className="size-4 shrink-0 text-warning" aria-hidden />
          ) : null}
          <p
            role={running ? 'status' : undefined}
            title={words}
            className="min-w-0 flex-1 text-sm max-sm:basis-full sm:truncate"
          >
            {words}
          </p>
          <AIBadge source={data || !review ? 'ai_builtin' : 'ai_agent'} className="shrink-0" />
          {hasMore && (
            <CollapsibleTrigger asChild>
              <Button variant="ghost" size="sm" className="shrink-0">
                {open
                  ? t('findings.aiAnswer.hideReasons', 'Hide reasons')
                  : t('findings.aiAnswer.showReasons', 'Show reasons')}
                <ChevronDown
                  className={cn('size-3.5 transition-transform', open && 'rotate-180')}
                  aria-hidden
                />
              </Button>
            </CollapsibleTrigger>
          )}
        </div>
        <CollapsibleContent className="space-y-4 border-t p-3">
          {failedTry && (
            <FailedTriageNotice
              run={failedTry}
              earlierAnswer={data !== null}
              findingId={finding.id}
            />
          )}
          {suggestion && differs && (
            <SeveritySuggestion
              finding={finding}
              triage={triage}
              suggestion={suggestion}
              words={differs}
            />
          )}
          {data && (
            <div className="space-y-3">
              {data.recommendation && (
                <p className="text-sm leading-relaxed">{data.recommendation}</p>
              )}
              <AnswerFigures data={data} />
              <p className="text-xs text-muted-foreground">{formatTime(data.createdAt)}</p>
            </div>
          )}
          <FindingAIReviewSection findingId={finding.id} />
        </CollapsibleContent>
      </section>
    </Collapsible>
  )
}

type T = ReturnType<typeof useTranslation>['t']

/** In words: what the AI suggests, what the finding has, and that nothing changed. */
function severityDiffers(
  t: T,
  finding: FindingDetail,
  severity: string,
  suggestion: AISeveritySuggestion
): string {
  const vars = {
    ai: t(`severity.${suggestion.severity}`, suggestion.severity),
    current: t(`severity.${severity}`, severity),
  }
  return finding.severityOverride
    ? t(
        'findings.aiAnswer.differsSet',
        'The AI suggests {ai}, a person set {current}. Nothing was changed.',
        vars
      )
    : t(
        'findings.aiAnswer.differs',
        'The AI suggests {ai}, the scanner says {current}. Nothing was changed.',
        vars
      )
}

/** That the AI suggests another severity, and the two ways a person has. */
function SeveritySuggestion({
  finding,
  triage,
  suggestion,
  words,
}: {
  finding: FindingDetail
  triage: Pick<FindingTriage, 'severity' | 'changeSeverity'>
  suggestion: AISeveritySuggestion
  words: string
}) {
  const { t } = useTranslation()
  const canRescore = useCanMutate('PATCH /api/v1/findings/{id}/severity')
  const mayChange = canRescore && !isTriageLocked(finding.source) && !finding.pendingSeverityRequest
  const ai = t(`severity.${suggestion.severity}`, suggestion.severity)
  const current = t(`severity.${triage.severity}`, triage.severity)
  return (
    <div className="space-y-2" data-slot="ai-severity-suggestion">
      <p className="text-sm font-medium">{words}</p>
      {mayChange && !suggestion.kept && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={suggestion.keep}>
            {t('findings.aiAnswer.keep', 'Keep {severity}', { severity: current })}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => triage.changeSeverity(suggestion.severity)}
          >
            {t('findings.aiAnswer.change', 'Change to {severity}', { severity: ai })}
          </Button>
        </div>
      )}
    </div>
  )
}

function AnswerFigures({ data }: { data: AITriageSummaryData }) {
  const { t } = useTranslation()
  return (
    <DetailFieldGrid className="sm:grid-cols-3">
      <DetailField label={t('findings.overviewTab.riskScore', 'Risk score')}>
        {data.riskScore !== undefined ? (
          <span
            className={cn('tabular-nums', data.riskScore >= 70 && 'font-medium text-destructive')}
          >
            {data.riskScore} / 100
          </span>
        ) : null}
      </DetailField>
      <DetailField label={t('findings.overviewTab.riskLevel', 'Risk level')}>
        {data.riskLevel ? (
          <span>{t(`findings.overviewTab.level.${data.riskLevel}`, data.riskLevel)}</span>
        ) : null}
      </DetailField>
      <DetailField
        label={t('findings.overviewTab.falsePositiveLikelihood', 'False-positive likelihood')}
      >
        <AIFalsePositiveLikelihood data={data} />
      </DetailField>
    </DetailFieldGrid>
  )
}
