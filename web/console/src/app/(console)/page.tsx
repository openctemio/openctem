'use client'

import { useMemo } from 'react'
import Link from '@/components/link'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import {
  ErrorState,
  MetricStrip,
  PageHeader,
  PageStack,
  RelativeTime,
  type MetricStripItem,
} from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { useAdminOverview } from '@console/features/admin-console/api/use-admin-overview'
import { useAdminAuditLogs } from '@console/features/admin-console/api/use-admin-audit'
import { useFeedFreshness } from '@console/features/admin-console/components/feed-freshness-banner'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { AdminActivityTable } from '@console/features/admin-console/components/admin-activity-table'
import { AttentionQueue } from '@console/features/admin-console/components/attention-queue'
import { InstallationHealthStrip } from '@console/features/admin-console/components/installation-health-strip'
import { buildHealthTiles } from '@console/features/admin-console/lib/installation-health'
import { useAdminOperations } from '@console/features/admin-console/api/use-admin-operations'
import { useAdminSystem } from '@console/features/admin-console/api/use-admin-system'
import {
  useAlertDestinations,
  useLeakedClearFields,
} from '@console/features/admin-console/api/use-platform-settings'
import {
  buildAlertAttention,
  buildAttention,
  buildFeedAttention,
  buildJobAttention,
  buildLeakedFieldsAttention,
  buildSystemAttention,
  mergeAttention,
} from '@console/features/admin-console/lib/attention'

export default function AdminOverviewPage() {
  const admin = useAdmin()
  const { t } = useTranslation()
  const overview = useAdminOverview()
  const activity = useAdminAuditLogs({ page: 1, perPage: 10, kind: 'changes' })
  // The installation's own state (disk, backup, certificates, services,
  // updates) belongs in the attention queue too.
  const system = useAdminSystem()
  const freshness = useFeedFreshness()
  const operations = useAdminOperations()
  const leakedFields = useLeakedClearFields()
  const alertDestinations = useAlertDestinations()
  const o = overview.data
  const sys = system.data

  const attention = useMemo(
    () =>
      mergeAttention(
        o ? buildAttention(o, admin) : [],
        sys ? buildSystemAttention(sys, o?.platform.platform_sensors.total) : [],
        buildFeedAttention(freshness.data),
        buildJobAttention(operations.data?.controllers),
        buildLeakedFieldsAttention(leakedFields.data),
        buildAlertAttention(alertDestinations.data)
      ),
    [o, sys, admin, freshness.data, operations.data, leakedFields.data, alertDestinations.data]
  )

  const health = useMemo(() => (o && sys ? buildHealthTiles(o, sys) : []), [o, sys])

  // Customer numbers. The installation's own state is in the health strip, and
  // refused administrator actions are an attention item: each is said once.
  const metrics: MetricStripItem[] = o
    ? [
        {
          key: 'orgs',
          label: t('admin.overview.organizations', 'Organizations'),
          value: o.organizations.total,
          href: '/organizations',
          hint: t('admin.overview.withoutOwner', '{count} without an owner', {
            count: o.organizations.without_owner,
          }),
          tone: o.organizations.without_owner > 0 ? 'warning' : 'default',
        },
        {
          key: 'requests',
          href: '/requests',
          label: t('admin.overview.accessRequests', 'Access requests waiting'),
          value: o.requests?.access_pending ?? 0,
        },
      ]
    : []

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('admin.nav.overview', 'Overview')}
          description={t(
            'admin.overview.description',
            'What needs a platform administrator now, and the state of the installation.'
          )}
        >
          {o && (
            <span className="text-xs text-muted-foreground">
              {t('admin.overview.updated', 'Updated')} <RelativeTime date={o.generated_at} />
            </span>
          )}
        </PageHeader>
        {overview.error && !o ? (
          <ErrorState
            title={t('admin.overview.errorTitle', 'the overview')}
            error={overview.error}
            onRetry={() => void overview.mutate()}
          />
        ) : (
          <>
            <section className="space-y-3" aria-labelledby="health-heading">
              <h2 id="health-heading" className="text-section">
                {t('admin.health.heading', 'Installation')}
              </h2>
              <InstallationHealthStrip tiles={health} loading={!o || !sys} />
            </section>
            <section className="space-y-3" aria-labelledby="attention-heading">
              <h2 id="attention-heading" className="text-section">
                {t('admin.attention.heading', 'Needs attention')}
                {attention.length > 0 && (
                  <span className="ms-2 text-sm font-normal text-muted-foreground tabular-nums">
                    {attention.length}
                  </span>
                )}
              </h2>
              <AttentionQueue items={attention} isLoading={overview.isLoading && !o} />
            </section>
            <section className="space-y-3" aria-labelledby="customers-heading">
              <h2 id="customers-heading" className="text-section">
                {t('admin.overview.customersHeading', 'Customers')}
              </h2>
              <MetricStrip items={metrics} loading={overview.isLoading && !o} />
            </section>
          </>
        )}
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-section">
              {t('admin.overview.recentActivity', 'Recent administrator activity')}
            </h2>
            <Button asChild variant="link" size="sm" className="h-auto p-0">
              <Link href="/security/activity">{t('admin.overview.viewAll', 'View all')}</Link>
            </Button>
          </div>
          <AdminActivityTable
            entries={(activity.data?.data ?? []).slice(0, 10)}
            isLoading={activity.isLoading}
          />
        </section>
      </PageStack>
    </Main>
  )
}
