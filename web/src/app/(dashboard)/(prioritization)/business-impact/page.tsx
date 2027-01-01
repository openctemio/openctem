'use client'

import { assetRiskScan, groupRiskScan } from '@/features/shared/lib/risk-scan'
import { useMemo } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { getAssetTypeLabel } from '@/features/assets/lib/asset-type-icon'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import type { ColumnDef } from '@tanstack/react-table'
import { Main } from '@/components/layout'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { ErrorState } from '@/features/shared/components/error-state'
import {
  PageHeader,
  PageStack,
  EmptyState,
  MetricStrip,
  RiskScoreBadge,
  DataTable,
  DataTableColumnHeader,
} from '@/features/shared'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Building2, Crown } from 'lucide-react'
import { useTenant } from '@/context/tenant-provider'
import { useDashboardStats } from '@/features/dashboard/hooks/use-dashboard-stats'
import { isPartUnavailable } from '@/features/dashboard/lib/stats-parts'
import { useAssetStats } from '@/features/assets/hooks/use-assets'
import { DEFAULT_ATTRIBUTION } from '@/features/assets/lib/inventory-url'
import {
  useBusinessUnits,
  type BusinessUnit,
} from '@/features/business-units/api/use-business-units'
import { useCrownJewels } from '@/features/crown-jewels/api/use-crown-jewels'
import { CRITICALITY_DOT_COLORS } from '@/lib/criticality-colors'
import { ASSET_CRITICALITY_LEVELS, CRITICALITY_LABELS } from '@/lib/criticality'
import { formatPercent } from '@/lib/format-metric'

type TFn = ReturnType<typeof useTranslation>['t']

/** A count nobody made yet: never shown as 0. */
function NotCounted() {
  const { t } = useTranslation()
  return (
    <span className="text-sm text-muted-foreground">
      {t('prioritization.businessImpact.notCounted', 'Not counted yet')}
    </span>
  )
}

function buildColumns(t: TFn): ColumnDef<BusinessUnit>[] {
  return [
    {
      accessorKey: 'name',
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('prioritization.businessImpact.col.unit', 'Business unit')}
        />
      ),
      cell: ({ row }) => (
        <div className="min-w-0">
          <span className="font-medium">{row.original.name}</span>
          {row.original.description && (
            <p className="line-clamp-1 text-xs text-muted-foreground">{row.original.description}</p>
          )}
        </div>
      ),
    },
    {
      accessorKey: 'owner_name',
      header: t('prioritization.businessImpact.col.owner', 'Owner'),
      cell: ({ row }) => (
        <span className="text-sm text-muted-foreground">
          {row.original.owner_name || t('prioritization.businessImpact.unassigned', 'Unassigned')}
        </span>
      ),
    },
    {
      accessorKey: 'asset_count',
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('prioritization.businessImpact.col.assets', 'Assets')}
        />
      ),
      cell: ({ row }) => <span className="tabular-nums">{row.original.asset_count}</span>,
    },
    {
      id: 'critical_finding_count',
      // Not counted sorts last, in both directions.
      accessorFn: (u) => u.critical_finding_count ?? undefined,
      sortUndefined: 'last',
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('prioritization.businessImpact.col.critical', 'Critical findings')}
        />
      ),
      cell: ({ row }) => {
        const n = row.original.critical_finding_count
        if (n === null) return <NotCounted />
        return (
          <span className={n > 0 ? 'font-medium tabular-nums text-destructive' : 'tabular-nums'}>
            {n}
          </span>
        )
      },
    },
    {
      id: 'finding_count',
      accessorFn: (u) => u.finding_count ?? undefined,
      sortUndefined: 'last',
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('prioritization.businessImpact.col.findings', 'Findings')}
        />
      ),
      cell: ({ row }) =>
        row.original.finding_count === null ? (
          <NotCounted />
        ) : (
          <span className="tabular-nums">{row.original.finding_count}</span>
        ),
    },
    {
      accessorKey: 'avg_risk_score',
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('prioritization.businessImpact.col.risk', 'Avg risk')}
        />
      ),
      // A unit nobody assigned an asset to has no risk to show, not "no open
      // risk": say what is missing.
      cell: ({ row }) =>
        row.original.asset_count === 0 ? (
          <EmptyCell
            className="text-sm"
            title={t(
              'prioritization.businessImpact.noAssetsTitle',
              'No assets are assigned to this unit, so there is no risk score'
            )}
          />
        ) : (
          <RiskScoreBadge
            score={Number((row.original.avg_risk_score || 0).toFixed(1))}
            scan={groupRiskScan({
              assetCount: row.original.asset_count,
              findingCount: row.original.finding_count,
            })}
            size="sm"
          />
        ),
    },
  ]
}

export default function BusinessImpactPage() {
  const { t } = useTranslation()
  const buColumns = useMemo(() => buildColumns(t), [t])
  const { currentTenant } = useTenant()
  const {
    stats,
    isLoading: statsLoading,
    error: statsError,
    mutate: retryStats,
  } = useDashboardStats(currentTenant?.id || null)
  const {
    stats: assetStats,
    isLoading: assetStatsLoading,
    error: assetStatsError,
    mutate: retryAssetStats,
  } = useAssetStats({ attribution: DEFAULT_ATTRIBUTION })
  const { data: buData, isLoading: buLoading, error: buError, mutate: retryBu } = useBusinessUnits()
  const {
    data: crownData,
    isLoading: crownLoading,
    error: crownError,
    mutate: retryCrown,
  } = useCrownJewels()

  const isLoading = statsLoading || assetStatsLoading || buLoading || crownLoading
  // The server names a part it could not read: the finding counts then count
  // as a failed read, never as zeros.
  const findingsFailure =
    statsError ??
    (isPartUnavailable(stats, 'findings') ? new Error('findings unavailable') : undefined)

  // Derived metrics from real data
  const criticalFindings = stats.findings.bySeverity['critical'] || 0
  const highFindings = stats.findings.bySeverity['high'] || 0
  // A crown jewel counts as critical whatever its own rating.
  const assetsByLevel = useMemo(() => {
    const counts: Record<string, number> = { ...assetStats.byCriticality }
    let raised = 0
    for (const [level, n] of Object.entries(assetStats.crownJewelsByCriticality ?? {})) {
      if (level === 'critical') continue
      counts[level] = Math.max((counts[level] ?? 0) - n, 0)
      raised += n
    }
    counts.critical = (counts.critical ?? 0) + raised
    return { counts, raised }
  }, [assetStats])
  const criticalAssets = assetsByLevel.counts.critical

  // Crown jewel assets sorted by risk score desc
  const topCrownJewels = useMemo(() => {
    const assets = (crownData?.data || []) as Array<{
      id: string
      name: string
      type: string
      risk_score?: number
      finding_count?: number
      last_scan?: { at?: string | null }
      criticality?: string
    }>
    return [...assets].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0)).slice(0, 5)
  }, [crownData])

  // Asset criticality breakdown — sorted critical→low, then Not rated
  const criticalityBreakdown = useMemo(() => {
    const total = assetStats.total || 1
    return ASSET_CRITICALITY_LEVELS.map((level) => {
      const count = assetsByLevel.counts[level] || 0
      return { level, count, percentage: (count / total) * 100 }
    })
  }, [assetStats.total, assetsByLevel])

  // Business units sorted by avg_risk_score desc
  const sortedUnits = useMemo(
    () =>
      [...(buData?.data || [])].sort((a, b) => (b.avg_risk_score || 0) - (a.avg_risk_score || 0)),
    [buData]
  )

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('prioritization.businessImpact.title', 'Business impact')}
          description={t(
            'prioritization.businessImpact.description',
            'Where vulnerabilities hit the business hardest, by asset criticality, crown jewel and business unit.'
          )}
        />

        {(findingsFailure && !statsLoading) || (assetStatsError && !assetStatsLoading) ? (
          <ErrorState
            title={t('prioritization.businessImpact.stat.errorTitle', 'business impact figures')}
            error={findingsFailure ?? assetStatsError}
            onRetry={() => {
              void retryStats()
              void retryAssetStats()
            }}
          />
        ) : (
          <MetricStrip
            loading={isLoading}
            error={findingsFailure ?? assetStatsError}
            items={[
              {
                key: 'assets',
                label: t('prioritization.businessImpact.stat.assets', 'Assets'),
                value: assetStats.total,
                hint: t(
                  'prioritization.businessImpact.stat.withFindings',
                  '{count} with findings',
                  {
                    count: assetStats.withFindings,
                  }
                ),
                href: '/assets',
              },
              {
                key: 'critical',
                label: t('prioritization.businessImpact.stat.critical', 'Critical findings'),
                value: criticalFindings,
                tone: 'danger',
                hint: t(
                  'prioritization.businessImpact.stat.highSeverity',
                  '{count} high severity',
                  {
                    count: highFindings,
                  }
                ),
                href: '/findings?severity=critical',
              },
              {
                key: 'criticalAssets',
                label: t('prioritization.businessImpact.stat.criticalAssets', 'Critical assets'),
                value: criticalAssets,
                hint: assetsByLevel.raised
                  ? t(
                      'prioritization.businessImpact.stat.crownRaised',
                      '{count} of them are crown jewels rated lower',
                      { count: assetsByLevel.raised }
                    )
                  : t(
                      'prioritization.businessImpact.stat.highRisk',
                      '{count} high-risk (score ≥ 70)',
                      { count: assetStats.highRiskCount }
                    ),
                // The inventory filter reads the asset's own rating: no link to
                // a list shorter than the figure.
                href: assetsByLevel.raised ? undefined : '/assets?criticalities=critical',
              },
            ]}
          />
        )}

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <Card>
            <CardHeader>
              <CardTitle>
                {t('prioritization.businessImpact.criticality.title', 'Asset criticality')}
              </CardTitle>
              <CardDescription>
                {t(
                  'prioritization.businessImpact.criticality.description',
                  'How your assets spread across criticality levels.'
                )}
              </CardDescription>
            </CardHeader>
            <CardContent data-testid="criticality-breakdown" className="space-y-4">
              {assetStatsError && !assetStatsLoading ? (
                <ErrorState
                  title={t(
                    'prioritization.businessImpact.criticality.errorTitle',
                    'asset criticality'
                  )}
                  error={assetStatsError}
                  onRetry={() => void retryAssetStats()}
                />
              ) : assetStatsLoading ? (
                Array.from({ length: 4 }).map((_, i) => (
                  <div key={i} className="space-y-2">
                    <Skeleton className="h-4 w-full" />
                    <Skeleton className="h-2 w-full" />
                  </div>
                ))
              ) : (
                criticalityBreakdown.map(({ level, count, percentage }) => (
                  <div key={level} className="space-y-2" data-testid={`criticality-${level}`}>
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-sm font-medium">
                        <span
                          className={`size-2 shrink-0 rounded-full ${CRITICALITY_DOT_COLORS[level]}`}
                        />
                        {t(`criticality.${level}`, CRITICALITY_LABELS[level])}
                      </span>
                      <span className="text-sm font-semibold tabular-nums">
                        {count}{' '}
                        <span className="text-xs font-normal text-muted-foreground">
                          ({formatPercent(percentage)})
                        </span>
                      </span>
                    </div>
                    <Progress value={percentage} className="h-2" />
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>
                {t('prioritization.businessImpact.crown.title', 'Crown jewels')}
              </CardTitle>
              <CardDescription>
                {t(
                  'prioritization.businessImpact.crown.description',
                  'Highest-risk crown-jewel assets ({total} in total).',
                  {
                    total: crownData?.total ?? 0,
                  }
                )}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {crownLoading ? (
                <div className="space-y-3">
                  {Array.from({ length: 5 }).map((_, i) => (
                    <Skeleton key={i} className="h-10 w-full" />
                  ))}
                </div>
              ) : crownError && !crownData ? (
                <ErrorState
                  title={t('prioritization.businessImpact.crown.errorTitle', 'crown jewels')}
                  error={crownError}
                  onRetry={() => void retryCrown()}
                />
              ) : topCrownJewels.length === 0 ? (
                <EmptyState
                  icon={Crown}
                  title={t('prioritization.businessImpact.crown.emptyTitle', 'No crown jewels yet')}
                  description={t(
                    'prioritization.businessImpact.crown.emptyDescription',
                    'Mark the assets your business depends on most as crown jewels.'
                  )}
                  action={
                    <Button variant="outline" size="sm" asChild>
                      <Link href="/crown-jewels">
                        {t('prioritization.businessImpact.crown.open', 'Open crown jewels')}
                      </Link>
                    </Button>
                  }
                  card={false}
                />
              ) : (
                <div className="divide-y">
                  {topCrownJewels.map((asset) => (
                    <div
                      key={asset.id}
                      className="flex items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium">{asset.name}</p>
                        <p className="flex gap-3 text-xs text-muted-foreground">
                          <span>{getAssetTypeLabel(asset.type, t)}</span>
                          <span>
                            {t('prioritization.businessImpact.crown.findings', '{count} findings', {
                              count: asset.finding_count ?? 0,
                            })}
                          </span>
                        </p>
                      </div>
                      <RiskScoreBadge
                        score={asset.risk_score ?? 0}
                        scan={assetRiskScan({
                          lastScan: asset.last_scan,
                          findingCount: asset.finding_count,
                        })}
                        size="sm"
                        labelled
                      />
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        <section className="space-y-3">
          <div>
            <h2 className="text-section">
              {t('prioritization.businessImpact.units.title', 'Business units')}
            </h2>
            <p className="text-sm text-muted-foreground">
              {t(
                'prioritization.businessImpact.units.description',
                'Risk by business area ({total} units), riskiest first.',
                {
                  total: buData?.total ?? 0,
                }
              )}
            </p>
          </div>
          {buLoading ? (
            <div className="space-y-2">
              {Array.from({ length: 4 }).map((_, i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : sortedUnits.length === 0 && !buError ? (
            <EmptyState
              icon={Building2}
              title={t('prioritization.businessImpact.units.emptyTitle', 'No business units yet')}
              description={t(
                'prioritization.businessImpact.units.emptyDescription',
                'Group assets by the part of the business that owns them.'
              )}
              action={
                <Button variant="outline" size="sm" asChild>
                  <Link href="/business-units">
                    {t('prioritization.businessImpact.units.open', 'Open business units')}
                  </Link>
                </Button>
              }
            />
          ) : (
            <DataTable
              columns={buColumns}
              data={sortedUnits}
              error={buError}
              onRetry={() => void retryBu()}
              errorTitle={t('prioritization.businessImpact.units.errorTitle', 'business units')}
              searchPlaceholder={t(
                'prioritization.businessImpact.units.search',
                'Search business units…'
              )}
              emptyMessage={t(
                'prioritization.businessImpact.units.noMatch',
                'No business units match'
              )}
              emptyDescription={t(
                'prioritization.businessImpact.units.noMatchHint',
                'Try a different search.'
              )}
            />
          )}
        </section>
      </PageStack>
    </Main>
  )
}
