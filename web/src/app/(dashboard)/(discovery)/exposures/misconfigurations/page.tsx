'use client'

import { useMemo } from 'react'
import dynamic from 'next/dynamic'
import { Main } from '@/components/layout'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { PageHeader, PageStack, EmptyState, ErrorState } from '@/features/shared'
import { Skeleton } from '@/components/ui/skeleton'
import { useDashboardStats } from '@/features/dashboard/hooks/use-dashboard-stats'
import { isPartUnavailable } from '@/features/dashboard/lib/stats-parts'
import { useFindingTypeStats } from '@/features/exposures/hooks'
import {
  CATEGORY_CHART_COLORS,
  ChartCard,
  ChartEmpty,
  OverviewSkeleton,
  OVERVIEW_CHARTS_GRID,
  SeverityBars,
  humanize,
  TypeBreakdownUnavailable,
  ExposuresTabs,
  ViewFindingsButton,
} from '@/features/exposures/components'
import { MISCONFIG_SOURCES } from '@/features/exposures/lib/type-sources'
import { categorySlices } from '@/features/exposures/lib/category-slices'
import { useTenant } from '@/context/tenant-provider'
import { useTranslation } from '@/context/i18n-provider'
import { Settings2 } from 'lucide-react'
import { formatNumber } from '@/lib/app-locale'
import { loadPart } from '@/lib/deployment-skew'

const AssetTypePie = dynamic(
  () => loadPart(() => import('@/features/exposures/components/asset-type-pie')),
  {
    ssr: false,
    loading: () => <Skeleton className="h-[300px] w-full" />,
  }
)

export default function MisconfigurationsPage() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id || null
  // Org-wide asset-type mix has no per-type variant.
  const { stats, isLoading: dashboardLoading, mutate: retryStats } = useDashboardStats(tenantId)
  // Type-scoped finding stats: misconfigurations come from IaC and cloud posture scanning.
  const {
    stats: typeStats,
    isLoading: typeLoading,
    error: typeError,
    mutate: retryTypeStats,
  } = useFindingTypeStats(tenantId, MISCONFIG_SOURCES)
  const isLoading = dashboardLoading || typeLoading

  // One colour per slice (the long tail folds into Other), names from the
  // asset type catalog in the reader's language.
  const assetTypeData = useMemo(
    () =>
      categorySlices(
        stats.assets.byType,
        CATEGORY_CHART_COLORS,
        (type) => t(`assets.typeLabel.${type}`, humanize(type)),
        t('exposures.misconfigurations.otherTypes', 'Other')
      ),
    [stats.assets.byType, t]
  )

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('exposures.page.title', 'Exposures')}
          description={t(
            'exposures.misconfigurations.description',
            'Infrastructure and cloud misconfigurations found by infrastructure-as-code and cloud scans, by severity.'
          )}
        >
          <ViewFindingsButton
            stats={typeStats}
            sources={MISCONFIG_SOURCES}
            isLoading={typeLoading}
          />
        </PageHeader>

        <ExposuresTabs />

        {/* The list is the findings page; this one is the charts. */}
        {typeError ? (
          <ErrorState
            title={t('exposures.misconfigurations.errorTitle', 'misconfiguration statistics')}
            error={typeError}
            onRetry={() => retryTypeStats()}
          />
        ) : isLoading ? (
          <OverviewSkeleton stats={false} />
        ) : typeStats.total === 0 ? (
          <EmptyState
            icon={Settings2}
            title={t('exposures.misconfigurations.emptyTitle', 'No misconfigurations yet')}
            description={t(
              'exposures.misconfigurations.emptyDescription',
              'Scan your infrastructure code and cloud accounts to find unsafe settings.'
            )}
            action={
              <Button variant="outline" size="sm" asChild>
                <Link href="/scans">{t('exposures.empty.setUpScan', 'Set up a scan')}</Link>
              </Button>
            }
          />
        ) : !typeStats.scoped ? (
          <TypeBreakdownUnavailable
            icon={Settings2}
            total={typeStats.total}
            noun={[
              t('exposures.misconfigurations.nounOne', 'misconfiguration'),
              t('exposures.misconfigurations.nounMany', 'misconfigurations'),
            ]}
            sources={MISCONFIG_SOURCES}
          />
        ) : (
          <PageStack>
            <div className={OVERVIEW_CHARTS_GRID}>
              <ChartCard
                title={t('exposures.type.findingsBySeverity', 'Findings by severity')}
                description={t(
                  'exposures.misconfigurations.severityDescription',
                  '{count} misconfigurations by severity',
                  { count: formatNumber(typeStats.total) }
                )}
              >
                <SeverityBars bySeverity={typeStats.bySeverity} />
              </ChartCard>
              <ChartCard
                unavailable={isPartUnavailable(stats, 'assets')}
                onRetry={() => void retryStats()}
                title={t('exposures.misconfigurations.assetsByType', 'Assets by type')}
                description={t(
                  'exposures.misconfigurations.assetsDescription',
                  'Your asset mix across {count} assets',
                  { count: formatNumber(stats.assets.total) }
                )}
              >
                {assetTypeData.length > 0 ? (
                  <AssetTypePie data={assetTypeData} />
                ) : (
                  <ChartEmpty
                    title={t('exposures.misconfigurations.assetsEmpty', 'No asset type data yet')}
                  />
                )}
              </ChartCard>
            </div>
          </PageStack>
        )}
      </PageStack>
    </Main>
  )
}
