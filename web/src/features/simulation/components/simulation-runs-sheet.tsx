'use client'

/**
 * A simulation's run history (GET /simulations/{id}/runs, pentest:read like
 * the list): each run's result, what the controls did, when and how long.
 * Opens over the simulation list.
 */

import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import {
  DetailHeader,
  DetailSection,
  DetailSections,
  DetailSheet,
  EmptyState,
  ErrorState,
  RelativeTime,
} from '@/features/shared'
import { formatDuration } from '@/lib/format-metric'

import { useSimulationRuns, type Simulation } from '../api/use-simulation-api'
import { SimulationResultBadge } from './result-badge'

export function SimulationRunsSheet({
  simulation,
  onClose,
}: {
  simulation: Simulation | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const { data, error, isLoading, mutate } = useSimulationRuns(simulation?.id ?? null, page)
  const runs = data?.data ?? []
  const pages = data?.total_pages ?? 1
  const observed = (word: string) => t(`validation.simulation.observed.${word}`, word)

  return (
    <DetailSheet
      open={!!simulation}
      onOpenChange={(open) => {
        if (!open) {
          setPage(1)
          onClose()
        }
      }}
      header={
        <DetailHeader
          title={simulation?.name ?? ''}
          meta={
            simulation
              ? [
                  simulation.mitre_technique_id || simulation.simulation_type,
                  t('validation.simulation.runs.count', undefined, {
                    count: data?.total ?? simulation.total_runs,
                  }),
                ].filter(Boolean)
              : []
          }
          onClose={onClose}
        />
      }
    >
      <DetailSections>
        <DetailSection title={t('validation.simulation.runs.title')}>
          {error ? (
            <ErrorState
              title={t('validation.simulation.runs.errorTitle')}
              error={error}
              onRetry={() => void mutate()}
            />
          ) : isLoading && !data ? null : runs.length === 0 ? (
            <EmptyState
              title={t('validation.simulation.runs.emptyTitle')}
              description={t('validation.simulation.runs.emptyDesc')}
            />
          ) : (
            <ul className="divide-y" data-testid="simulation-runs">
              {runs.map((run) => (
                <li
                  key={run.id}
                  className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 py-2"
                >
                  <SimulationResultBadge result={run.result} />
                  <span className="text-sm text-muted-foreground">
                    {run.started_at ? <RelativeTime date={run.started_at} past /> : null}
                  </span>
                  {run.duration_ms > 0 && (
                    <span className="text-sm tabular-nums text-muted-foreground">
                      {formatDuration(run.duration_ms, { from: 'ms' })}
                    </span>
                  )}
                  {(run.detection || run.prevention) && (
                    <span className="w-full min-w-0 break-words text-sm">
                      {[
                        run.detection &&
                          t('validation.simulation.runs.detection', undefined, {
                            value: observed(run.detection),
                          }),
                        run.prevention &&
                          t('validation.simulation.runs.prevention', undefined, {
                            value: observed(run.prevention),
                          }),
                      ]
                        .filter(Boolean)
                        .join('. ')}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
          {pages > 1 && (
            <div className="flex items-center justify-end gap-2 pt-2">
              <Button
                size="sm"
                variant="outline"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                {t('common.table.previousPage')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={page >= pages}
                onClick={() => setPage((p) => p + 1)}
              >
                {t('common.table.nextPage')}
              </Button>
            </div>
          )}
        </DetailSection>
      </DetailSections>
    </DetailSheet>
  )
}
