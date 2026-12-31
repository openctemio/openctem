'use client'

/**
 * "Who did what" on a finding: one row per step that happened, never editable
 * (server/docs/specs/reviewer-and-fixer.md). No step, no group. The people a
 * finding concerns now are the other group, `FindingPeople`.
 */

import { ChevronRight } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { ActorName } from '@/features/shared/components/actor-name'
import { PropertyGroup, PropertyRow } from '@/features/shared/components/detail/property-list'
import { useUrlFilter } from '@/hooks/use-url-param'
import { formatDate, formatDateTime } from '@/lib/app-locale'
import type { FindingDetail } from '../../types'

/** A step's second line: what came of it and when; the full time on hover. */
function StepNote({ result, at }: { result?: string; at?: string }) {
  const { locale } = useTranslation()
  const day = at ? formatDate(at, { month: 'short', day: 'numeric', year: 'numeric' }, locale) : ''
  const text = [result, day].filter(Boolean).join(', ')
  if (!text) return null
  return (
    <span
      className="block text-xs text-muted-foreground tabular-nums"
      title={at ? formatDateTime(new Date(at)) : undefined}
    >
      {text}
    </span>
  )
}

function useDecisionLabel() {
  const { t } = useTranslation()
  return (decision?: string): string | undefined =>
    decision
      ? (
          {
            confirmed: t('findings.status.confirmed', 'Confirmed'),
            false_positive: t('findings.status.false_positive', 'False positive'),
            accepted: t('findings.status.accepted', 'Risk accepted'),
            duplicate: t('findings.status.duplicate', 'Duplicate'),
            kept_open: t('findings.triagedBy.keptOpen', 'Kept open'),
            ai_answer_refused: t('findings.triagedBy.aiRefused', "The AI's answer refused"),
          } as Record<string, string>
        )[decision]
      : undefined
}

function HistoryLink() {
  const { t } = useTranslation()
  // The activity panel of the finding page (`?activity=open`).
  const [, setActivity] = useUrlFilter('activity', '')
  return (
    <button
      type="button"
      onClick={() => setActivity('open')}
      className="mt-1 inline-flex items-center gap-0.5 rounded-sm text-sm font-medium text-primary hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none max-md:min-h-11"
    >
      {t('findings.whoDid.history', 'View history')}
      <ChevronRight className="size-3.5" aria-hidden />
    </button>
  )
}

export interface FindingWhoDidProps {
  triage?: FindingDetail['triage']
  /** The page has a history panel to open; a drawer shows its own summary. */
  historyLink?: boolean
}

export function FindingWhoDid({ triage, historyLink }: FindingWhoDidProps) {
  const { t } = useTranslation()
  const decisionLabel = useDecisionLabel()
  if (!triage) return null
  return (
    <div data-slot="finding-who-did">
      <PropertyGroup caption={t('findings.whoDid.title', 'Who did what')}>
        <PropertyRow label={t('findings.whoDid.triage', 'Triage')} top>
          <span className="block min-w-0">
            <ActorName name={triage.name} via={triage.via} />
            <StepNote result={decisionLabel(triage.decision)} at={triage.at} />
          </span>
        </PropertyRow>
      </PropertyGroup>
      {historyLink && <HistoryLink />}
    </div>
  )
}
