'use client'

import { Main } from '@/components/layout'
import { PageHeader, PageStack, EmptyState, ErrorState, ViewSwitcher } from '@/features/shared'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { useDashboardStats } from '@/features/dashboard/hooks/use-dashboard-stats'
import { isPartUnavailable } from '@/features/dashboard/lib/stats-parts'
import { useFindingTypeStats } from '@/features/exposures/hooks'
import {
  ChartCard,
  OverviewSkeleton,
  OVERVIEW_CHARTS_WITH_TREND_GRID,
  OVERVIEW_TREND_CELL,
  SeverityDonut,
  SeverityTrend,
  StatusBars,
  TypeBreakdownUnavailable,
  ExposuresTabs,
  ViewFindingsButton,
} from '@/features/exposures/components'
import { useTenant } from '@/context/tenant-provider'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Bug, LayoutGrid, List } from 'lucide-react'
import { VulnerabilityCatalogTab } from '@/features/vulnerabilities'
import { usePermissions, Permission } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import { VULNERABILITY_SOURCES } from '@/features/exposures/lib/type-sources'
import { formatNumber } from '@/lib/app-locale'

const TABS = ['overview', 'catalog'] as const

function OverviewTab() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id || null
  // Org-wide finding trend has no per-type variant.
  const { stats, isLoading: dashboardLoading, mutate: retryStats } = useDashboardStats(tenantId)
  const {
    stats: typeStats,
    isLoading: typeLoading,
    error: typeError,
    mutate: retryTypeStats,
  } = useFindingTypeStats(tenantId, VULNERABILITY_SOURCES)

  if (typeError)
    return (
      <ErrorState
        title={t('exposures.vulnerabilities.errorTitle', 'vulnerability statistics')}
        error={typeError}
        onRetry={() => retryTypeStats()}
      />
    )

  if (dashboardLoading || typeLoading) return <OverviewSkeleton stats={false} trend />

  if (typeStats.total === 0)
    return (
      <EmptyState
        icon={Bug}
        title={t('exposures.vulnerabilities.emptyTitle', 'No vulnerability data yet')}
        description={t(
          'exposures.vulnerabilities.emptyDescription',
          'Run vulnerability scans to discover exposures across your attack surface.'
        )}
      />
    )

  if (!typeStats.scoped)
    return (
      <TypeBreakdownUnavailable
        icon={Bug}
        total={typeStats.total}
        noun={[
          t('exposures.vulnerabilities.nounOne', 'vulnerability'),
          t('exposures.vulnerabilities.nounMany', 'vulnerabilities'),
        ]}
        sources={VULNERABILITY_SOURCES}
      />
    )

  return (
    <PageStack>
      <div className={OVERVIEW_CHARTS_WITH_TREND_GRID}>
        <ChartCard
          title={t('exposures.type.severityDistribution', 'Severity distribution')}
          description={t(
            'exposures.vulnerabilities.severityDescription',
            '{count} vulnerabilities by severity',
            { count: formatNumber(typeStats.total) }
          )}
        >
          <SeverityDonut bySeverity={typeStats.bySeverity} />
        </ChartCard>
        <ChartCard
          title={t('exposures.type.status', 'Status')}
          description={t(
            'exposures.vulnerabilities.statusDescription',
            'Where each vulnerability is in remediation'
          )}
        >
          <StatusBars byStatus={typeStats.byStatus} />
        </ChartCard>

        <ChartCard
          className={OVERVIEW_TREND_CELL}
          unavailable={isPartUnavailable(stats, 'finding_trend')}
          onRetry={() => void retryStats()}
          title={t('exposures.type.findingTrend', 'Finding trend')}
          description={t(
            'exposures.type.trendDescription',
            'Severity over time across all findings (a per-type trend is not available yet)'
          )}
        >
          <SeverityTrend
            data={stats.findingTrend}
            height={350}
            emptyDescription={t(
              'exposures.vulnerabilities.trendEmpty',
              'Run scans to start tracking vulnerability trends.'
            )}
          />
        </ChartCard>
      </div>
    </PageStack>
  )
}

export default function VulnerabilitiesPage() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  // Same SWR key as OverviewTab's call, so this is one request, not two.
  const { stats: typeStats, isLoading: typeLoading } = useFindingTypeStats(
    currentTenant?.id || null,
    VULNERABILITY_SOURCES
  )
  const { can } = usePermissions()
  const canReadCatalog = can(Permission.VulnerabilitiesRead)
  // Summary (?tab=overview) is the dashboard landing, visible to everyone with
  // findings:read; the CVE catalog is the deeper exploration view. The
  // vulnerabilities affecting the caller's assets are the /vulnerabilities
  // list (one list per pattern), linked from the header. The tab lives in the
  // URL so a view can be linked to.
  const [tabParam, setTab] = useUrlFilter('tab', 'overview')
  const tab =
    (TABS as readonly string[]).includes(tabParam) && (tabParam === 'overview' || canReadCatalog)
      ? tabParam
      : 'overview'
  const canOpenList = canReadCatalog && can(Permission.FindingsRead)

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('exposures.page.title', 'Exposures')}
          description={t(
            'exposures.vulnerabilities.description',
            'Vulnerability findings across your assets, the CVEs behind them, and the CVE catalog.'
          )}
          viewSwitcher={
            canReadCatalog ? (
              <ViewSwitcher
                options={[
                  {
                    value: 'summary',
                    label: t('exposures.vulnerabilities.summaryView', 'Summary'),
                    icon: LayoutGrid,
                  },
                  {
                    value: 'catalog',
                    label: t('exposures.vulnerabilities.catalogView', 'CVE catalog'),
                    icon: List,
                  },
                ]}
                value={tab === 'catalog' ? 'catalog' : 'summary'}
                onChange={(v) => setTab(v === 'catalog' ? 'catalog' : '')}
              />
            ) : undefined
          }
        >
          {/* On a phone the catalog list comes first: these links to the
              findings stay in the Summary view. */}
          <div
            className={cn(
              'flex flex-wrap items-center gap-2',
              tab === 'catalog' && 'max-md:hidden'
            )}
          >
            {canOpenList && (
              <Button asChild variant="outline" size="sm">
                <Link href="/vulnerabilities">
                  <Bug aria-hidden />
                  {t('exposures.vulnerabilities.openList', 'Vulnerabilities on my assets')}
                </Link>
              </Button>
            )}
            <ViewFindingsButton
              stats={typeStats}
              sources={VULNERABILITY_SOURCES}
              isLoading={typeLoading}
            />
          </div>
        </PageHeader>

        <ExposuresTabs />

        {tab === 'catalog' ? <VulnerabilityCatalogTab /> : <OverviewTab />}
      </PageStack>
    </Main>
  )
}
