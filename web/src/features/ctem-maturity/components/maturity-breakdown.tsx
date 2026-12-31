'use client'

import { Gauge } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import { formatRate } from '@/lib/format-metric'
import type { MaturityBreakdown, MaturityComponent } from '../api/use-ctem-maturity'

/** English names for the component names returned by ctemcycle.ComputeMaturity. */
const COMPONENT_FALLBACK: Record<string, string> = {
  validation_coverage: 'Validation coverage',
  resolution_throughput: 'Resolution throughput',
  mttr_trend: 'MTTR trend',
  priority_stability: 'Priority stability',
  scope_stability: 'Scope stability',
}

/** Score to traffic-light accent: the semantic success, warning and destructive tokens. */
export function scoreTone(score: number): string {
  if (score >= 80) return 'text-success'
  if (score >= 50) return 'text-warning'
  return 'text-destructive'
}

/**
 * How a component was derived, in the reader's language: from its stable
 * detail code; the server's English sentence only for a code this build does
 * not know yet.
 */
export function componentDetail(
  c: Pick<MaturityComponent, 'detail' | 'detail_code'>,
  t: (key: string, fallback?: string) => string
): string {
  if (c.detail_code && /^[a-z][a-z0-9_]*$/.test(c.detail_code))
    return t(`insights.maturity.detail.${c.detail_code}`, c.detail)
  return c.detail
}

function formatNumber(v: number, locale: string, digits: number): string {
  return new Intl.NumberFormat(locale, { maximumFractionDigits: digits }).format(v)
}

/**
 * A component the score does not use this cycle (nothing to measure: no fix
 * to prove, no earlier cycle) has weight 0. Its 0 is "no data", never a failing
 * mark, so it reads "Not scored".
 */
export function isScored(c: Pick<MaturityComponent, 'weight'>): boolean {
  return c.weight > 0
}

function ComponentRow({ c, measured }: { c: MaturityComponent; measured: boolean }) {
  const { t, locale } = useTranslation()
  const scored = isScored(c)
  return (
    <div className="rounded-md border p-3">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-sm font-medium">
            {t(
              `insights.maturity.component.${c.name}`,
              COMPONENT_FALLBACK[c.name] ?? c.name.replace(/_/g, ' ')
            )}
          </p>
          <p className="text-muted-foreground mt-0.5 text-xs">{componentDetail(c, t)}</p>
        </div>
        <div className="shrink-0 whitespace-nowrap text-end">
          {scored ? (
            <>
              <span className={cn('text-lg font-semibold tabular-nums', scoreTone(c.score))}>
                {Math.round(c.score)}
              </span>
              <span className="text-muted-foreground text-xs"> / 100</span>
            </>
          ) : (
            <span className="text-muted-foreground text-sm font-medium">
              {t('insights.maturity.notScored', 'Not scored')}
            </span>
          )}
        </div>
      </div>
      {scored && (
        <div className="mt-2">
          <Progress value={c.score} />
        </div>
      )}
      <div className="text-muted-foreground mt-2 flex items-center justify-between text-xs tabular-nums">
        <span>
          {t('insights.maturity.weight', 'weight')}{' '}
          <span className="text-foreground font-medium">{formatRate(c.weight)}</span>
        </span>
        <span>
          {t('insights.maturity.raw', 'raw')}{' '}
          <span className="text-foreground font-medium">
            {measured && scored ? formatNumber(c.raw_value, locale, 1) : '—'}
          </span>
        </span>
        <span>
          {t('insights.maturity.contribution', 'contribution')}{' '}
          <span className="text-foreground font-medium">
            {measured && scored ? `+${formatNumber(c.contribution, locale, 1)}` : '—'}
          </span>
        </span>
      </div>
    </div>
  )
}

/**
 * MaturityBreakdownCard renders the composite maturity score and, below
 * it, every weighted component that produces it — so the number is
 * explainable by hand: the overall score is the sum of each part's score
 * times its weight. Nothing is a black box.
 */
export function MaturityBreakdownCard({
  maturity,
  className,
}: {
  maturity: MaturityBreakdown
  className?: string
}) {
  const { t } = useTranslation()
  const components = maturity.components ?? []
  // One cycle is not a trend: raw values and contributions need at least two.
  const measured = maturity.cycles_analyzed >= 2
  const score = Math.round(maturity.score)
  // No component could be scored (nothing was fixed, nothing compared): the
  // overall is not a failing 0, it cannot be computed yet.
  const computable = components.some(isScored)

  return (
    <Card className={cn(className)}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Gauge className="text-muted-foreground h-4 w-4" />
          {t('insights.maturity.breakdown.title', 'CTEM program maturity')}
        </CardTitle>
        <CardDescription>
          {t(
            maturity.cycles_analyzed === 1
              ? 'insights.maturity.breakdown.description.one'
              : 'insights.maturity.breakdown.description.other',
            undefined,
            { count: maturity.cycles_analyzed }
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-end justify-between">
          <span className="text-muted-foreground text-sm">
            {t('insights.maturity.breakdown.overall', 'Overall')}
          </span>
          {computable ? (
            <span className={cn('text-figure-lead tabular-nums', scoreTone(score))}>
              {score}
              <span className="text-muted-foreground ms-1 text-body font-normal">/ 100</span>
            </span>
          ) : (
            <span className="text-muted-foreground font-medium text-body">
              {t(
                'insights.maturity.overallNotComputable',
                'Cannot be computed yet: nothing in this cycle could be measured.'
              )}
            </span>
          )}
        </div>
        {computable && <Progress value={score} />}

        <div className="grid gap-2 sm:grid-cols-2">
          {components.map((c) => (
            <ComponentRow key={c.name} c={c} measured={measured} />
          ))}
        </div>
      </CardContent>
    </Card>
  )
}
