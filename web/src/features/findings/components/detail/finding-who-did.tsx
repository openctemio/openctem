'use client'

/**
 * "Who did what" on a finding: one row per step that happened, never editable
 * (server/docs/specs/reviewer-and-fixer.md). No step, no group. The people a
 * finding concerns now are the other group, `FindingPeople`.
 */

import { useState } from 'react'
import { ChevronRight } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { actorDisplayName, ActorName } from '@/features/shared/components/actor-name'
import { ViaLine } from '@/features/shared/components/via-line'
import { PropertyGroup, PropertyRow } from '@/features/shared/components/detail/property-list'
import { useUrlFilter } from '@/hooks/use-url-param'
import { formatDate, formatDateTime } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import type { ApiFindingActor, ApiFindingSteps } from '../../api/finding-api.types'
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
    <Button variant="link" size="inline" onClick={() => setActivity('open')}>
      {t('findings.whoDid.history', 'View history')}
      <ChevronRight className="size-3.5 rtl:rotate-180" aria-hidden />
    </Button>
  )
}

/** Why the platform took a step by itself. */
function useAutomaticLabel() {
  const { t } = useTranslation()
  return (reason?: ApiFindingActor['reason']): string => {
    switch (reason) {
      case 'retest':
        return t('findings.properties.closedByRetest', 'Automatic, because the retest passed')
      case 'covered_scan':
        return t('findings.properties.closedByScan', 'Automatic, because a scan no longer found it')
      case 'source':
        return t('findings.whoDid.bySource', 'Automatic, because its source reports it fixed')
      case 'vex':
        return t('findings.whoDid.byVex', 'Automatic, from a VEX statement')
      case 'import':
        return t('findings.whoDid.byImport', 'Automatic, from an import')
      default:
        return t('findings.whoDid.automatic', 'Automatic')
    }
  }
}

const TRACKERS = { jira: 'Jira', github: 'GitHub', gitlab: 'GitLab' } as const

/** Who took a step: a person, the platform, a tracker, or nobody on record. */
export function StepActor({ actor }: { actor: ApiFindingActor }) {
  const { t } = useTranslation()
  const automatic = useAutomaticLabel()
  switch (actor.kind) {
    case 'person':
    case 'former_member':
      return <ActorName name={actor.name} via={actor.via} />
    case 'automatic':
      // An AI agent that ran by itself says so, with who answers for it.
      if (actor.via) return <ViaLine via={actor.via} />
      return <span className="block break-words">{automatic(actor.reason)}</span>
    case 'tracker': {
      const tool = actor.tool
        ? TRACKERS[actor.tool]
        : t('findings.whoDid.aTracker', 'the ticket tracker')
      return (
        <span className="block break-words">
          {actor.account
            ? t('findings.whoDid.inTracker', '{account} in {tool}', {
                account: toDisplayText(actor.account, 100),
                tool,
              })
            : t('findings.whoDid.changedInTracker', 'Changed in {tool}', { tool })}
        </span>
      )
    }
    default:
      return (
        <span className="block text-muted-foreground">
          {t('findings.whoDid.unknown', 'Nobody recorded who')}
        </span>
      )
  }
}

/** "Nguyen Lan asked"; an AI keeps its mark, the platform reads as itself. */
function Asked({ actor }: { actor: ApiFindingActor }) {
  const { t } = useTranslation()
  if ((actor.kind === 'person' || actor.kind === 'former_member') && !actor.via) {
    return (
      <span className="block break-words">
        {t('findings.whoDid.asked', '{name} asked', {
          name: actorDisplayName(t, actor.name, true),
        })}
      </span>
    )
  }
  return <StepActor actor={actor} />
}

function useOutcomeLabel() {
  const { t } = useTranslation()
  return (retest: NonNullable<ApiFindingSteps['retest']>): string | undefined => {
    if (retest.pending) return t('findings.whoDid.waiting', 'Waiting')
    switch (retest.outcome) {
      case 'confirmed_fixed':
        return t('findings.whoDid.passed', 'Passed')
      case 'not_reproduced':
        return t('findings.whoDid.notReproduced', 'Not reproduced')
      case 'still_vulnerable':
      case 'still_exposed_elsewhere':
        return t('findings.whoDid.notPassed', 'Not passed')
      case 'inconclusive':
        return t('findings.whoDid.inconclusive', 'Inconclusive')
      default:
        return undefined
    }
  }
}

export interface FindingWhoDidProps {
  triage?: FindingDetail['triage']
  /** The steps after triage; who closed it is on the closed line instead. */
  steps?: ApiFindingSteps
  /** The page has a history panel to open; a drawer shows its own summary. */
  historyLink?: boolean
}

export function FindingWhoDid({ triage, steps, historyLink }: FindingWhoDidProps) {
  const { t } = useTranslation()
  const decisionLabel = useDecisionLabel()
  const outcomeLabel = useOutcomeLabel()
  // A phone shows the latest step only, so the tabs stay near.
  const [allSteps, setAllSteps] = useState(false)

  const rows: { key: string; label: string; at?: string; value: React.ReactNode }[] = []
  if (triage) {
    rows.push({
      key: 'triage',
      label: t('findings.whoDid.triage', 'Triage'),
      at: triage.at,
      value: (
        <>
          <ActorName name={triage.name} via={triage.via} />
          <StepNote result={decisionLabel(triage.decision)} at={triage.at} />
        </>
      ),
    })
  }
  const fix = steps?.fix_reported
  if (fix) {
    rows.push({
      key: 'fix',
      label: t('findings.whoDid.fixReported', 'Fix reported'),
      at: fix.at,
      value: (
        <>
          <StepActor actor={fix.by} />
          <StepNote at={fix.at} />
        </>
      ),
    })
  }
  const retest = steps?.retest
  if (retest) {
    rows.push({
      key: 'retest',
      label: t('findings.whoDid.retest', 'Retest'),
      at: retest.at,
      value: (
        <>
          <Asked actor={retest.requested_by} />
          <StepNote result={outcomeLabel(retest)} at={retest.at} />
        </>
      ),
    })
  }
  const approval = steps?.approval
  if (approval) {
    rows.push({
      key: 'approval',
      label: t('findings.whoDid.approval', 'Approval'),
      at: approval.at,
      value: (
        <>
          <StepActor actor={approval.approved_by} />
          <span className="block text-xs text-muted-foreground">
            <Asked actor={approval.requested_by} />
          </span>
          <StepNote at={approval.at} />
        </>
      ),
    })
  }
  if (rows.length === 0) return null
  const time = (at?: string) => (at ? Date.parse(at) : 0)
  const latest = rows.reduce((a, b) => (time(b.at) >= time(a.at) ? b : a)).key

  return (
    // The links stand below the group, so the group's room goes under them too.
    <div data-slot="finding-who-did" className={historyLink ? 'md:pb-3' : undefined}>
      <PropertyGroup caption={t('findings.whoDid.title', 'Who did what')}>
        {rows.map((row) => (
          <PropertyRow
            key={row.key}
            label={row.label}
            top
            className={!allSteps && row.key !== latest ? 'max-md:hidden' : undefined}
          >
            <span className="block min-w-0">{row.value}</span>
          </PropertyRow>
        ))}
      </PropertyGroup>
      {/* Side by side, so their touch targets never stack on a phone. */}
      <div className="flex flex-wrap items-center gap-x-6">
        {rows.length > 1 && (
          <span className="md:hidden">
            <Button
              variant="link"
              size="inline"
              aria-expanded={allSteps}
              onClick={() => setAllSteps((v) => !v)}
            >
              {allSteps
                ? t('findings.whoDid.latestOnly', 'Latest step only')
                : t('findings.whoDid.allSteps', 'All steps')}
            </Button>
          </span>
        )}
        {historyLink && <HistoryLink />}
      </div>
    </div>
  )
}
