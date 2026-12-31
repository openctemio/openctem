'use client'

import { ShieldCheck } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import { useValidationCoverage, type SeverityCoverage } from '../api/use-validation-coverage'
import { SEVERITY_LEVELS } from '@/lib/severity'
import { SEVERITY_LABELS as SHARED_SEVERITY_LABELS } from '@/lib/severity'
import { ErrorState } from '@/features/shared/components/error-state'
import { EmptyState } from '@/features/shared/components/empty-state'
import { formatPercent } from '@/lib/format-metric'

// Severity display order + accent (most-critical first).
const SEVERITY_ORDER: readonly string[] = SEVERITY_LEVELS
const SEVERITY_LABEL: Record<string, string> = SHARED_SEVERITY_LABELS

function sortBands(bands: SeverityCoverage[]): SeverityCoverage[] {
  return [...bands].sort((a, b) => {
    const ia = SEVERITY_ORDER.indexOf(a.severity)
    const ib = SEVERITY_ORDER.indexOf(b.severity)
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib)
  })
}

function pctColor(pct: number): string {
  if (pct >= 80) return 'text-success'
  if (pct >= 40) return 'text-warning'
  return 'text-destructive'
}

/**
 * ValidationCoverageCard shows how much of the tenant's exposure has actually
 * been re-checked (CTEM Validation KPI): overall % + per-severity breakdown.
 */
export function ValidationCoverageCard({ className }: { className?: string }) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useValidationCoverage()

  return (
    <Card className={cn(className)}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="text-muted-foreground h-4 w-4" />
          {t('validation.coverageCard.title', 'Validation coverage')}
        </CardTitle>
        <CardDescription>
          {t(
            'validation.coverageCard.description',
            'Share of findings re-checked by a sensor (has validation evidence).'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && !data ? (
          <ErrorState
            title={t('validation.coverageCard.errorTitle', 'validation coverage')}
            error={error}
            onRetry={() => void mutate()}
          />
        ) : isLoading ? (
          <Skeleton className="h-24 w-full" />
        ) : !data || data.total === 0 ? (
          <EmptyState
            card={false}
            title={t('validation.coverageCard.empty', 'No findings to validate yet')}
            description={t(
              'validation.coverageCard.emptyHint',
              'Run a validation from a finding to start building coverage.'
            )}
          />
        ) : (
          <>
            <div>
              <div className="mb-1 flex items-end justify-between">
                <span className="text-muted-foreground text-sm">
                  {t('validation.coverageCard.overall', 'Overall')}
                </span>
                <span className={cn('text-2xl font-semibold', pctColor(data.overall_pct))}>
                  {formatPercent(data.overall_pct)}
                </span>
              </div>
              <Progress value={data.overall_pct} />
              <p className="text-muted-foreground mt-1 text-xs">
                {t(
                  'validation.coverageCard.validated',
                  '{validated} of {total} findings validated',
                  {
                    validated: data.validated,
                    total: data.total,
                  }
                )}
              </p>
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              {sortBands(data.by_severity ?? []).map((b) => (
                <div
                  key={b.severity}
                  className="flex items-center justify-between rounded-md border px-3 py-2"
                >
                  <span className="text-sm">
                    {t(`severity.${b.severity}`, SEVERITY_LABEL[b.severity] ?? b.severity)}
                  </span>
                  <span className="text-muted-foreground text-xs">
                    <span className={cn('font-medium', pctColor(b.pct))}>
                      {formatPercent(b.pct)}
                    </span>{' '}
                    ({b.validated}/{b.total})
                  </span>
                </div>
              ))}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
