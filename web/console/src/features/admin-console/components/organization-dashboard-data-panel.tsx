'use client'

import { useState } from 'react'
import { Ellipsis } from 'lucide-react'
import { toast } from 'sonner'
import { ActionMenu } from '@/components/ui/action-menu'
import { IconButton } from '@/components/ui/icon-button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { ErrorState } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { formatDateSafe } from '@/lib/format-date'
import { AdminApiError } from '@console/lib/admin-api/client'
import { rebuildDashboardData, useDashboardDataStatus } from '../api/use-admin-dashboard-data'

interface Props {
  tenantId: string
  /** ops_admin or super_admin (the route's gate); others see the status only. */
  canRebuild: boolean
}

/**
 * "Rebuild dashboard data" (ops_admin+, once per hour per organization, shared
 * with the organization's own request; audited). A rare upkeep action, so it
 * sits in the page header's menu and not among the figures.
 */
export function OrganizationDashboardDataMenu({ tenantId, canRebuild }: Props) {
  const { t } = useTranslation()
  const { data, mutate } = useDashboardDataStatus(tenantId)
  const [busy, setBusy] = useState(false)
  if (!canRebuild || !data) return null

  const rebuild = async () => {
    setBusy(true)
    try {
      await mutate(await rebuildDashboardData(tenantId), { revalidate: false })
      toast.success(t('admin.org.dashboardData.requested', 'Rebuild requested.'))
    } catch (err) {
      if (err instanceof AdminApiError && err.status === 429) {
        toast.error(
          t('admin.org.dashboardData.tooSoon', 'Dashboard data can be rebuilt once per hour.')
        )
        void mutate()
      } else {
        toast.error(t('admin.org.dashboardData.failed', 'Could not request a rebuild.'))
      }
    } finally {
      setBusy(false)
    }
  }

  const label = t('admin.org.dashboardData.rebuild', 'Rebuild dashboard data')
  const nextAt = data.next_rebuild_at
    ? t('admin.org.dashboardData.nextAt', 'Next rebuild possible at {time}', {
        time: formatDateSafe(data.next_rebuild_at, 'p'),
      })
    : undefined
  const unavailable =
    nextAt ??
    (data.running
      ? t('admin.org.dashboardData.running', 'Running')
      : data.pending || busy
        ? t('admin.org.dashboardData.pending', 'Requested')
        : undefined)

  return (
    <ActionMenu
      title={t('admin.org.dashboardData.title', 'Dashboard data')}
      label={label}
      trigger={
        <IconButton label={label} variant="ghost" size="icon-sm" tooltip={false}>
          <Ellipsis aria-hidden="true" />
        </IconButton>
      }
      items={[
        {
          id: 'rebuild',
          label,
          disabledReason: unavailable,
          onSelect: () => void rebuild(),
        },
      ]}
    />
  )
}

/** An organization's dashboard data: last rebuild, drift the last run corrected, state. */
export function OrganizationDashboardDataPanel({ tenantId, canRebuild }: Props) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useDashboardDataStatus(tenantId)
  const title = t('admin.org.dashboardData.title', 'Dashboard data')

  if (error) {
    return <ErrorState title={title} error={error} onRetry={() => void mutate()} />
  }
  if (isLoading || !data) {
    return <Skeleton className="h-32 w-full" />
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>
          {t(
            'admin.org.dashboardData.description',
            'The figures behind the organization dashboards. They update with every change and are rechecked every night.'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <dt className="text-muted-foreground">
              {t('admin.org.dashboardData.lastRebuilt', 'Last full rebuild')}
            </dt>
            <dd>{formatDateSafe(data.rebuilt_at, 'PPp')}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">
              {t('admin.org.dashboardData.lastDrift', 'Fixed in last check')}
            </dt>
            <dd>
              {data.last_drift ?? (
                <EmptyCell title={t('admin.org.dashboardData.noCheck', 'No check has run yet')} />
              )}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">
              {t('admin.org.dashboardData.pendingChanges', 'Changes waiting')}
            </dt>
            <dd>{data.queue_depth}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">{t('admin.org.dashboardData.state', 'State')}</dt>
            <dd>
              {data.running
                ? t('admin.org.dashboardData.running', 'Running')
                : data.pending
                  ? t('admin.org.dashboardData.pending', 'Requested')
                  : t('admin.org.dashboardData.idle', 'Idle')}
            </dd>
          </div>
        </dl>
        {canRebuild && data.next_rebuild_at && (
          <p className="text-body text-muted-foreground">
            {t('admin.org.dashboardData.nextAt', 'Next rebuild possible at {time}', {
              time: formatDateSafe(data.next_rebuild_at, 'p'),
            })}
          </p>
        )}
      </CardContent>
    </Card>
  )
}
