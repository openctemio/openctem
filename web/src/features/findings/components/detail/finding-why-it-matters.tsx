'use client'

/**
 * "Why it matters" — how urgent the finding is for this organisation and why:
 * the P-class with the classifier's reason, then the signals behind it
 * grouped as exploitation / exposure / business impact. Answers "how bad is
 * this for us?" in the first screen, where severity alone cannot.
 *
 * Everything shown comes from the finding response. The score breakdown
 * (GET …/priority-explanation) is fetched only when the reader opens "How
 * this was scored".
 */

import { useState } from 'react'
import Link from '@/components/link'
import { Activity, Building2, ChevronRight, Gavel, Globe, ShieldQuestion } from 'lucide-react'
import { Skeleton } from '@/components/ui/skeleton'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import { safeHref } from '@/lib/safe-href'
import { PriorityClassBadge } from '../priority-class-badge'
import { ScoreBreakdown } from './priority-explanation-card'
import { useFindingPriorityExplanation } from '../../api/use-finding-priority-explanation'
import { PRIORITY_CLASS_CONFIG, type FindingDetail, type PriorityClass } from '../../types'
import { findingStatusesInCategory } from '../../types/finding.types'
import { PriorityClassSla, usePrioritySlaBasis } from '@/features/sla/components/priority-class-sla'
import { riskSignals, type RiskSignal, type SignalGroup } from '../../lib/finding-signals'
import { assetDetailHref, isLinkableAssetId } from '../../lib/asset-link'
import { useTranslation } from '@/context/i18n-provider'
import { priorityReasonText, prioritySources, raisedByCrownJewel } from '../../lib/priority-reason'

/**
 * The API caps a finding at P2 while its asset's attribution is not
 * confirmed (RFC-036 §6.8) and says so in the reason with this phrase
 * (vulnerability.AttributionCapReason).
 */
export const ATTRIBUTION_CAP_PHRASE = 'capped at P2 until ownership is confirmed'

export function isAttributionCapped(reason: string | null | undefined): boolean {
  return !!reason && reason.includes(ATTRIBUTION_CAP_PHRASE)
}

/** A closed finding has no deadline: the SLA sentence and its basis are left out. */
const CLOSED = new Set<string>(findingStatusesInCategory('closed'))

const GROUPS: { key: SignalGroup; labelKey: string; label: string; icon: React.ElementType }[] = [
  {
    key: 'exploitation',
    labelKey: 'findings.whyItMatters.exploitation',
    label: 'Exploitation',
    icon: Activity,
  },
  { key: 'exposure', labelKey: 'findings.whyItMatters.exposure', label: 'Exposure', icon: Globe },
  {
    key: 'impact',
    labelKey: 'findings.whyItMatters.impact',
    label: 'Business impact',
    icon: Building2,
  },
]

const EFFECT_DOT: Record<RiskSignal['effect'], string> = {
  raises: 'bg-destructive',
  lowers: 'bg-success',
  neutral: 'bg-muted-foreground/50',
}

const EFFECT_WORD: Record<RiskSignal['effect'], { key: string; fallback: string }> = {
  raises: { key: 'findings.whyItMatters.raises', fallback: 'raises priority' },
  lowers: { key: 'findings.whyItMatters.lowers', fallback: 'lowers priority' },
  neutral: { key: 'findings.whyItMatters.context', fallback: 'context' },
}

export function SignalChip({ signal }: { signal: RiskSignal }) {
  const { t } = useTranslation()
  return (
    <li
      className="inline-flex min-h-7 items-center gap-1.5 rounded-md border bg-card px-2 py-0.5 text-sm"
      title={signal.detail}
      data-effect={signal.effect}
    >
      <span
        aria-hidden
        className={cn('size-1.5 shrink-0 rounded-full', EFFECT_DOT[signal.effect])}
      />
      <span>{signal.label}</span>
      <span className="sr-only">
        ({t(EFFECT_WORD[signal.effect].key, EFFECT_WORD[signal.effect].fallback)})
      </span>
    </li>
  )
}

function ScoreDetails({
  findingId,
  priorityClass,
}: {
  findingId: string
  priorityClass?: PriorityClass | null
}) {
  const { t } = useTranslation()
  const { explanation, isLoading } = useFindingPriorityExplanation(findingId)
  if (isLoading) return <Skeleton className="mt-2 h-28 w-full" />
  if (!explanation) {
    return (
      <p className="mt-2 text-sm text-muted-foreground">
        {t('findings.whyItMatters.noBreakdown', 'No score breakdown for this finding.')}
      </p>
    )
  }
  return (
    <div className="mt-2 space-y-2">
      {explanation.source === 'rule' && explanation.rule_name && (
        <Badge variant="secondary" className="gap-1">
          <Gavel className="h-3 w-3" aria-hidden />
          {t('findings.whyItMatters.setByRule', 'Set by rule: {rule}', {
            rule: explanation.rule_name,
          })}
        </Badge>
      )}
      {explanation.score_breakdown && (
        <ScoreBreakdown breakdown={explanation.score_breakdown} priorityClass={priorityClass} />
      )}
    </div>
  )
}

function SlaBasis({
  priorityClass,
  assetId,
  severity,
}: {
  priorityClass: PriorityClass
  assetId?: string
  severity?: string
}) {
  const basis = usePrioritySlaBasis(priorityClass, assetId, severity)
  if (!basis) return null
  return (
    <p className="mt-1 text-xs text-muted-foreground" data-slot="sla-basis">
      {basis}
    </p>
  )
}

/**
 * What raised the finding's priority on the business side, each a link to
 * where it is set: the asset as a crown jewel (only when the reason says that
 * decided the class), and the business unit or service the API named in the
 * reason. Nothing when neither applies.
 */
export function PrioritySourceLinks({
  finding,
  reason,
}: {
  finding: FindingDetail
  reason: string | null | undefined
}) {
  const { t } = useTranslation()
  const links: { key: string; href: string; label: string }[] = []
  if (raisedByCrownJewel(reason) && finding.assets.some((a) => a.isCrownJewel)) {
    links.push({
      key: 'crown',
      href: '/crown-jewels',
      label: t('findings.whyItMatters.source.crownJewel', 'Crown jewel'),
    })
  }
  for (const src of prioritySources(reason)) {
    const q = encodeURIComponent(src.name)
    links.push(
      src.kind === 'unit'
        ? {
            key: `unit-${src.name}`,
            href: `/business-units?q=${q}`,
            label: t('findings.whyItMatters.source.unit', 'Business unit {name}', {
              name: src.name,
            }),
          }
        : {
            key: `service-${src.name}`,
            href: `/business-services?q=${q}`,
            label: t('findings.whyItMatters.source.service', 'Business service {name}', {
              name: src.name,
            }),
          }
    )
  }
  if (links.length === 0) return null
  return (
    <p
      className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm"
      data-slot="priority-source"
    >
      <span className="text-muted-foreground">
        {t('findings.whyItMatters.source.label', 'Raised by')}
      </span>
      {links.map((l) => (
        <Link
          key={l.key}
          href={safeHref(l.href) ?? '#'}
          className="font-medium underline underline-offset-2"
        >
          {l.label}
        </Link>
      ))}
    </p>
  )
}

export interface FindingWhyItMattersProps {
  finding: FindingDetail
  /** `compact` for the drawer: one flat list of chips, no group labels. */
  compact?: boolean
  /** The page: a block of the tab panel (no card, section title). The drawer keeps the card. */
  flat?: boolean
  /** `false` where the due date is shown beside it: leaves out the window, which is one more read per asset. */
  sla?: boolean
  className?: string
}

export function FindingWhyItMatters({
  finding,
  compact,
  flat,
  sla = true,
  className,
}: FindingWhyItMattersProps) {
  const { t } = useTranslation()
  // Closed until asked for: the page loads from the finding's view alone, and
  // the score breakdown is read only once someone opens it.
  const [scoreOpen, setScoreOpen] = useState(false)
  const signals = riskSignals(finding, t)
  const pc = finding.priorityClass
  if (!pc && signals.length === 0) return null

  const cfg = pc ? PRIORITY_CLASS_CONFIG[pc] : undefined
  const reason = finding.priorityClassReason
  const slaAsset = isLinkableAssetId(finding.assets[0]?.id) ? finding.assets[0].id : undefined
  const closed = CLOSED.has(finding.status)

  return (
    <section
      aria-labelledby={`why-${finding.id}`}
      data-slot="finding-why"
      className={cn(!flat && 'rounded-lg border bg-card p-4', className)}
    >
      <h2 id={`why-${finding.id}`} className={flat ? 'text-section' : 'text-sm font-semibold'}>
        {t('findings.whyItMatters.heading', 'Why it matters')}
      </h2>

      {pc && cfg && (
        <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1">
          <PriorityClassBadge priorityClass={pc} showWord showTooltip={false} />
          {sla && !closed && (
            <PriorityClassSla
              priorityClass={pc}
              assetId={slaAsset}
              variant="sentence"
              className="text-sm text-muted-foreground"
            />
          )}
          {finding.priorityClassOverride && (
            <Badge variant="outline" className="text-xs">
              {t('findings.whyItMatters.setManually', 'Set manually')}
            </Badge>
          )}
        </div>
      )}
      {reason && (
        <p className="mt-1.5 text-sm text-muted-foreground">{priorityReasonText(reason, t)}</p>
      )}
      <PrioritySourceLinks finding={finding} reason={reason} />
      {sla && pc && !closed && (
        <SlaBasis priorityClass={pc} assetId={slaAsset} severity={finding.severity} />
      )}
      {isAttributionCapped(reason) && (
        <div
          role="note"
          aria-label={t('findings.whyItMatters.ownershipNote', 'Ownership not confirmed')}
          className="mt-2 flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 p-2 text-sm"
        >
          <ShieldQuestion className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
          {/* The text takes the note's full width; the link sits under it. */}
          <div className="min-w-0 flex-1">
            <p>
              {t(
                'findings.whyItMatters.ownershipText',
                "This asset has not been confirmed as your organisation's, so the finding is held at P2."
              )}
            </p>
            {isLinkableAssetId(finding.assets[0]?.id) && (
              <Link
                href={assetDetailHref(finding.assets[0].id)}
                className="mt-1 inline-block font-medium underline underline-offset-2"
              >
                {t('findings.whyItMatters.verifyOwnership', 'Verify ownership')}
              </Link>
            )}
          </div>
        </div>
      )}

      {signals.length > 0 &&
        (compact ? (
          <ul
            className="mt-3 flex flex-wrap gap-1.5"
            aria-label={t('findings.whyItMatters.riskSignals', 'Risk signals')}
          >
            {signals.map((s) => (
              <SignalChip key={s.key} signal={s} />
            ))}
          </ul>
        ) : (
          // The groups that have chips share the column in equal parts (two
          // groups: halves, three: thirds), so they spread over the whole
          // width; under 14rem a part, they stack.
          <div
            data-slot="signal-groups"
            className="mt-3 grid grid-cols-[repeat(auto-fit,minmax(min(100%,14rem),1fr))] gap-x-8 gap-y-3"
          >
            {GROUPS.map((g) => {
              const items = signals.filter((s) => s.group === g.key)
              if (items.length === 0) return null
              const Icon = g.icon
              return (
                <div key={g.key} className="min-w-0">
                  <h3 className="mb-1.5 flex items-center gap-1.5 text-xs text-muted-foreground">
                    <Icon className="h-3.5 w-3.5" aria-hidden />
                    {t(g.labelKey, g.label)}
                  </h3>
                  <ul className="flex flex-wrap gap-1.5" aria-label={t(g.labelKey, g.label)}>
                    {items.map((s) => (
                      <SignalChip key={s.key} signal={s} />
                    ))}
                  </ul>
                </div>
              )
            })}
          </div>
        ))}

      {pc && !compact && (
        <details
          open={scoreOpen}
          className="group mt-3 text-sm"
          onToggle={(e) => setScoreOpen((e.target as HTMLDetailsElement).open)}
        >
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 rounded-sm text-xs text-muted-foreground select-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none [&::-webkit-details-marker]:hidden">
            <ChevronRight
              className="h-3 w-3 transition-transform group-open:rotate-90"
              aria-hidden
            />
            {t('findings.whyItMatters.howScored', 'How this was scored')}
          </summary>
          {scoreOpen && <ScoreDetails findingId={finding.id} priorityClass={pc} />}
        </details>
      )}
    </section>
  )
}
