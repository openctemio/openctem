'use client'

import { TriangleAlert } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { HealthStatus } from '@/components/ui/health-status'
import { useTranslation } from '@/context/i18n-provider'
import { MetricStrip } from '@/features/shared'
import { cn } from '@/lib/utils'
import { formatPercent } from '@/lib/format-metric'

import type { CharterEvaluation } from '../types'
import {
  OUTCOME_HEALTH,
  describeCriterion,
  measuredOnCycleScope,
  outcomeLabel,
} from '../charter-outcome'

/**
 * CharterOutcome shows how a closed cycle did against its charter: the
 * completion rate and counts as one MetricStrip, then each success criterion
 * with its verdict and the measured value (or why it could not be measured).
 *
 * The outcome says what the criteria were measured on: the assets of the
 * cycle's scope, or, for an evaluation stored before cycles measured their own
 * scope, the whole organization. Only then does it warn when the cycle's scope
 * is narrower (`scopeNarrower`), because those figures count assets the cycle
 * never covered.
 */
export function CharterOutcome({
  evaluation,
  scopeNarrower = false,
}: {
  evaluation: CharterEvaluation
  scopeNarrower?: boolean
}) {
  const { t } = useTranslation()
  const criteria = evaluation.criteria ?? []
  const met = evaluation.met ?? 0
  const unmet = evaluation.unmet ?? 0
  const notMeasurable = evaluation.not_measurable ?? 0
  const rate = evaluation.completion_rate
  const onCycle = measuredOnCycleScope(evaluation)
  const noAssets = evaluation.measured_on === 'no_assets'

  return (
    // A plain section, not a Card: MetricStrip draws its own frame and the
    // style contract forbids card-in-card.
    <section aria-labelledby="charter-outcome-heading" className="space-y-3">
      <div>
        <h3 id="charter-outcome-heading" className="text-section">
          {t('scoping.outcome.title', 'Success criteria outcome')}
        </h3>
        <p className="text-sm text-muted-foreground">
          {t(
            'scoping.outcome.intro',
            'Each criterion checked against the metrics measured between activation and close.'
          )}
        </p>
        <p className="text-sm font-medium" data-testid="outcome-measured-on">
          {noAssets
            ? t('scoping.outcome.noAssets', 'The cycle has no assets')
            : onCycle
              ? t('scoping.outcome.measuredOnCycle', 'Measured on the assets of this cycle')
              : t('scoping.outcome.measuredOn', 'Measured on the whole organization')}
        </p>
      </div>
      {scopeNarrower && !onCycle && !noAssets && (
        <Alert data-testid="outcome-scope-warning">
          <TriangleAlert aria-hidden />
          <AlertTitle>
            {t(
              'scoping.outcome.scopeWarning.title',
              'The scope of this cycle is smaller than the organization'
            )}
          </AlertTitle>
          <AlertDescription>
            {t(
              'scoping.outcome.scopeWarning.body',
              'The figures below count every asset and finding of the organization, including those outside this cycle. A criterion can be unmet because of work outside the cycle.'
            )}
          </AlertDescription>
        </Alert>
      )}
      {/* metric-error-ok: the figures come from the evaluation prop of an already loaded cycle */}
      <MetricStrip
        items={[
          {
            key: 'completion',
            label: t('scoping.outcome.completionRate', 'Completion rate'),
            value: rate === undefined ? '—' : formatPercent(rate),
            hint:
              rate === undefined
                ? t('scoping.outcome.nothingMeasurable', 'nothing measurable')
                : undefined,
          },
          { key: 'met', label: outcomeLabel('met', t), value: met },
          { key: 'unmet', label: outcomeLabel('unmet', t), value: unmet, tone: 'danger' },
          {
            key: 'not_measurable',
            label: outcomeLabel('not_measurable', t),
            value: notMeasurable,
          },
        ]}
      />

      {criteria.length === 0 ? (
        // empty-state-ok: a result line under the outcome figures above, not an empty section
        <p className="text-sm text-muted-foreground">
          {t('scoping.outcome.noCriteria', 'The charter had no success criteria.')}
        </p>
      ) : (
        <ul className="divide-y rounded-xl border bg-card">
          {criteria.map((c, i) => {
            const outcome = c.outcome ?? 'not_measurable'
            return (
              <li key={i} className="flex items-start justify-between gap-3 px-3 py-2.5">
                <div className="min-w-0 space-y-0.5">
                  <p className="text-sm font-medium">
                    {c.name || t('scoping.outcome.untitled', 'Untitled criterion')}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {c.metric || t('scoping.outcome.noMetric', 'No metric')},{' '}
                    {c.target || t('scoping.outcome.noTarget', 'no target')}
                  </p>
                  <p
                    className={cn(
                      'text-xs tabular-nums',
                      outcome === 'unmet' ? 'text-destructive' : 'text-muted-foreground'
                    )}
                  >
                    {describeCriterion(c, t)}
                  </p>
                </div>
                <HealthStatus
                  state={OUTCOME_HEALTH[outcome]}
                  label={outcomeLabel(outcome, t)}
                  value={outcome}
                />
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}
