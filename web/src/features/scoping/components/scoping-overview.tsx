'use client'

import { useCallback, useMemo } from 'react'
import Link from '@/components/link'
import { CheckCircle2, Circle } from 'lucide-react'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Skeleton } from '@/components/ui/skeleton'
import { ErrorState, MetricStrip, NextStepCard, PageHeader, PageStack } from '@/features/shared'
import { Permission, useHasPermission, useNavItemAccess } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import { useScopingSummary } from '../api'
import {
  nextStep,
  readinessRows,
  readinessScore,
  scopingTiles,
  visibleReadiness,
  type ReadinessRow,
} from '../readiness'
import { useTranslation } from '@/context/i18n-provider'

function ReadinessList({ rows }: { rows: ReadinessRow[] }) {
  const { t } = useTranslation()
  const score = readinessScore(rows)
  return (
    <Card className="gap-0">
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-4">
        <div className="space-y-1">
          <CardTitle>{t('scoping.overview.readiness', 'Readiness')}</CardTitle>
          <CardDescription>
            {t(
              'scoping.overview.readinessHint',
              'What a cycle needs written down before it starts.'
            )}
          </CardDescription>
        </div>
        <span className="text-sm font-medium tabular-nums whitespace-nowrap">
          {t('scoping.overview.readyCount', '{ready} of {total} ready', score)}
        </span>
      </CardHeader>
      <CardContent className="px-0 pb-0">
        <ul className="divide-y border-t">
          {rows.map((r) => (
            <li
              key={r.key}
              className="flex items-center gap-3 px-4 py-3 sm:px-6"
              data-ready={r.ready}
            >
              {r.ready ? (
                <CheckCircle2
                  className="h-4 w-4 shrink-0 text-success"
                  aria-label={t('scoping.overview.ready', 'Ready')}
                />
              ) : (
                <Circle
                  className="h-4 w-4 shrink-0 text-muted-foreground"
                  aria-label={t('scoping.overview.notReady', 'Not ready')}
                />
              )}
              {/* Label over value on a phone, side by side from sm up. */}
              <div className="min-w-0 flex-1 sm:flex sm:items-center sm:justify-between sm:gap-3">
                <p className={cn('text-sm', !r.ready && 'font-medium')}>{r.label}</p>
                <p className="text-sm text-muted-foreground tabular-nums sm:text-end">{r.value}</p>
              </div>
              <Button asChild size="sm" variant={r.ready ? 'ghost' : 'outline'}>
                <Link
                  href={r.href}
                  aria-label={t('scoping.overview.rowAction', '{action}: {label}', {
                    action: r.action,
                    label: r.label,
                  })}
                >
                  {r.action}
                </Link>
              </Button>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

/**
 * Scoping overview: one next step, picked by fixed ranked rules, then one
 * figure per Scoping page (each opens its page), then the readiness
 * checklist folded behind a link for auditors. One API call
 * (GET /scoping/summary); anything about a module that is off is left out.
 */
export function ScopingOverview() {
  const { t, locale } = useTranslation()
  const { data, error, isLoading, mutate } = useScopingSummary()
  const allowed = useNavItemAccess()
  const moduleOn = useCallback((module: string) => allowed({ module }), [allowed])
  // A step the reader may not do is not offered; the server stays the gate.
  const scope = useHasPermission(Permission.ScopeWrite)
  const assets = useHasPermission(Permission.AssetsWrite)
  const services = useHasPermission(Permission.BusinessServicesWrite)
  const owners = useHasPermission(Permission.GroupsWrite)
  const may = useMemo(
    () => ({ scope, assets, services, owners }),
    [scope, assets, services, owners]
  )
  const rows = useMemo(
    () => (data ? visibleReadiness(readinessRows(data, t, may), moduleOn) : []),
    [data, moduleOn, t, may]
  )
  // Starting a cycle creates one, which needs the write permission.
  const canStartCycle = useHasPermission(Permission.CTEMCyclesWrite)
  const step = useMemo(
    () => (data ? nextStep(data, t, moduleOn, canStartCycle, may) : null),
    [data, t, moduleOn, canStartCycle, may]
  )
  const tiles = useMemo(
    () => (data ? scopingTiles(data, t, locale, moduleOn) : []),
    [data, t, locale, moduleOn]
  )
  const score = readinessScore(rows)

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('scoping.overview.title', 'Scoping')}
          description={t(
            'scoping.overview.description',
            'What matters, what we test, and what it changed.'
          )}
        />

        {error ? (
          <ErrorState
            title={t('scoping.overview.loadError', 'the scoping summary')}
            error={error}
            onRetry={() => mutate()}
          />
        ) : isLoading || !data || !step ? (
          <PageStack>
            <Skeleton className="h-24 w-full rounded-lg" />
            {/* metric-error-ok: a failed summary read shows the error state above instead of this strip */}
            <MetricStrip items={[]} loading />
          </PageStack>
        ) : (
          <PageStack>
            <NextStepCard
              label={t('scoping.next.label', 'Next step')}
              title={step.title}
              why={step.why}
              action={step.action}
            />
            {/* metric-error-ok: a failed summary read shows the error state above instead of this strip */}
            <MetricStrip items={tiles} />
            <Collapsible>
              <CollapsibleTrigger asChild>
                <Button variant="link" size="inline">
                  {t('scoping.overview.checklist', 'Checklist ({ready} of {total} ready)', score)}
                </Button>
              </CollapsibleTrigger>
              <CollapsibleContent className="pt-3">
                <ReadinessList rows={rows} />
              </CollapsibleContent>
            </Collapsible>
          </PageStack>
        )}
      </PageStack>
    </Main>
  )
}
