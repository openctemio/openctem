'use client'

/**
 * The priority score breakdown shown inside "Why it matters" (the factors
 * themselves are rendered by finding-why-it-matters.tsx).
 *
 *   12.5 / 15  P0 Immediate     Impact 3.5 ▰▰▰▰▰▱▱   Likelihood 5.0 ▰▰▰▰▰▰▰   Exposure 4.0 ▰▰▰▰▰▰▱
 *   Sum of three 0 to 5 scores. Explains the class only.
 *
 * Bars take the priority ramp (scoreBand in priority-colors.ts), so a high
 * score and a P0 badge are one colour. The value is always written beside the
 * bar and the bar is a named meter, so colour is never the only cue.
 */

import { useTranslation } from '@/context/i18n-provider'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { PRIORITY_DOT_CLASS, scoreBand, type PriorityClass } from '@/lib/priority-colors'
import { cn } from '@/lib/utils'
import type { PriorityScoreBreakdown } from '../../api/use-finding-priority-explanation'
import { PriorityClassBadge } from '../priority-class-badge'

/** One labeled 0-5 sub-score: name (with a hint), value and a thick bar. */
export function SubScoreRow({
  label,
  hint,
  value,
}: {
  label: string
  hint: string
  value: number
}) {
  const clamped = Math.max(0, Math.min(5, value))
  const band = scoreBand(clamped)
  return (
    <div data-slot="sub-score" data-band={band} className="min-w-0 space-y-1.5">
      <div className="flex items-baseline justify-between gap-2">
        <Tooltip>
          <TooltipTrigger asChild>
            <span
              tabIndex={0}
              className="rounded-sm text-body text-foreground underline decoration-dotted underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
            >
              {label}
            </span>
          </TooltipTrigger>
          <TooltipContent side="top" className="max-w-xs">
            {hint}
          </TooltipContent>
        </Tooltip>
        <span className="text-body font-semibold tabular-nums">{clamped.toFixed(1)}</span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={5}
        aria-valuenow={clamped}
        aria-valuetext={`${clamped.toFixed(1)} / 5`}
        className="h-2.5 w-full overflow-hidden rounded-full bg-muted"
      >
        <div
          data-slot="sub-score-fill"
          className={cn('h-full rounded-full', PRIORITY_DOT_CLASS[band])}
          style={{ width: `${(clamped / 5) * 100}%` }}
        />
      </div>
    </div>
  )
}

/**
 * Transparent composite score (ctem.org prioritization model). Read-only: it
 * EXPLAINS the class above, it does not decide it — the P0-P3 cascade stays
 * authoritative. Shown only when the backend supplies the breakdown.
 */
export function ScoreBreakdown({
  breakdown,
  priorityClass,
}: {
  breakdown: PriorityScoreBreakdown
  priorityClass?: PriorityClass | null
}) {
  const { t } = useTranslation()
  const reductionPct = Math.round(breakdown.control_reduction * 100)
  // The total takes the finding's class colour; without one, its own band.
  const total = priorityClass ?? scoreBand(breakdown.score, 15)
  return (
    <div data-slot="score-breakdown" className="rounded-lg border bg-card p-4 md:p-5">
      <div className="grid gap-5 md:grid-cols-[auto_minmax(0,1fr)] md:items-center md:gap-8">
        <div className="flex items-center gap-3 md:flex-col md:items-start md:gap-2">
          <div className="flex items-baseline gap-1">
            <span
              data-slot="score-total"
              aria-label={t('findings.priorityCard.score', 'Priority score')}
              className="text-3xl leading-none font-semibold tabular-nums" // anatomy-ok: score total inside an explanation card, not a page metric (MetricStrip tiles are links)
            >
              {breakdown.score.toFixed(1)}
            </span>
            <span className="text-body text-muted-foreground">/ 15</span>
          </div>
          <PriorityClassBadge priorityClass={total} showWord showTooltip={false} />
        </div>
        <div className="grid gap-4 sm:grid-cols-3 sm:gap-6">
          <SubScoreRow
            label={t('findings.priorityCard.impact', 'Impact')}
            hint={t(
              'findings.priorityCard.impactHint',
              'How much harm it would cause: asset value and data affected.'
            )}
            value={breakdown.impact}
          />
          <SubScoreRow
            label={t('findings.priorityCard.likelihood', 'Likelihood')}
            hint={t(
              'findings.priorityCard.likelihoodHint',
              'How likely an attacker is to use it: exploit and threat signals.'
            )}
            value={breakdown.likelihood}
          />
          <SubScoreRow
            label={t('findings.priorityCard.expo', 'Exposure')}
            hint={t(
              'findings.priorityCard.expoHint',
              'How reachable it is for an attacker: network and access paths.'
            )}
            value={breakdown.exposure}
          />
        </div>
      </div>
      <p className="mt-4 text-cap text-muted-foreground">
        {t(
          'findings.priorityCard.formulaNote',
          'Sum of three 0 to 5 scores. Explains the class only.'
        )}
        {reductionPct > 0 &&
          ` ${t('findings.priorityCard.formulaControls', 'Reduced by {pct}% for controls.', { pct: reductionPct })}`}
      </p>
    </div>
  )
}
