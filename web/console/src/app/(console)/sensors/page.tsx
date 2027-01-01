'use client'

import { Main } from '@/components/layout'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState, PageHeader, PageStack } from '@/features/shared'
import {
  createSharedSensorEnrollmentToken,
  useSharedSensorsSetting,
} from '@console/features/admin-console/api/use-scan-policy'
import { useSharedFleet } from '@console/features/admin-console/api/use-shared-fleet'
import { useInstanceScanZones } from '@console/features/admin-console/api/use-instance-scan-zones'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { InstanceScanZonesCard } from '@console/features/admin-console/components/instance-scan-zones-card'
import { SharedSensorEnroll } from '@console/features/admin-console/components/shared-sensor-enroll'
import { SharedFleetPanel } from '@console/features/admin-console/components/shared-fleet-panels'
import { adminHas } from '@console/features/admin-console/types'
import { NETWORK_PERMISSION } from '@console/features/admin-console/components/private-destinations-panel'
import { TenableConnectorRow } from '@console/features/admin-console/components/tenable-connector-row'

/**
 * Platform sensors: the sensors the platform itself owns (passive discovery, AI
 * worker, shared scanners and, where the server has it, the feed relay), their enrollment, state and scan
 * zones. It is not behind the shared-scanning rollout gate: that gate only
 * decides whether organizations may use these sensors, so a platform sensor
 * can be connected and watched before shared scanning is turned on. Any
 * administrator reads; a super admin enrolls, pauses, retires and edits zones
 * (the API enforces it with a reason and a fresh code). Shared scanning for
 * organizations stays in Scanning > Platform scanning.
 */
export default function PlatformSensorsPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const canEdit = adminHas(me, 'platform.sensors.manage')
  const shared = useSharedSensorsSetting()
  const zones = useInstanceScanZones()
  // The feed relay role is named only once the server reports it: a platform
  // sensor advertising the relay tool (a release without the feature never does).
  const fleet = useSharedFleet()
  const relayPresent = !!fleet.data?.sensors?.some((s) => s.tools?.includes('feed.relay'))
  const gateClosed = !!shared.data && !shared.data.ready
  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('admin.sensors.pageTitle', 'Platform sensors')}
          description={t(
            'admin.sensors.pageDesc',
            'Sensors the platform owns. Organizations never see them by name.'
          )}
        >
          <SharedSensorEnroll
            canEdit={canEdit}
            onIssue={({ name, ttlMinutes, reason, code }) =>
              createSharedSensorEnrollmentToken({
                name,
                ttl_minutes: ttlMinutes,
                reason,
                totp_code: code,
              })
            }
          />
        </PageHeader>
        <TenableConnectorRow canEdit={adminHas(me, NETWORK_PERMISSION)} />
        {/* The fleet is the page's list and comes first; the shared-scanning
            note sits behind the info mark of its title row, so it appearing
            once the setting is read moves nothing. */}
        <SharedFleetPanel
          note={
            gateClosed
              ? relayPresent
                ? t(
                    'admin.sensors.sharedClosed',
                    'Organizations cannot use shared scanning in this release yet. Sensors connected now serve platform roles (feed relay, passive discovery, AI worker) and start scanning for organizations when shared scanning is turned on.'
                  )
                : t(
                    'admin.sensors.sharedClosedNoRelay',
                    'Organizations cannot use shared scanning in this release yet. Sensors connected now serve platform roles (passive discovery, AI worker) and start scanning for organizations when shared scanning is turned on.'
                  )
              : undefined
          }
        />
        {zones.error ? (
          <ErrorState
            title={t('admin.instanceZones.errorTitle')}
            error={zones.error}
            onRetry={() => void zones.mutate()}
          />
        ) : zones.isLoading || !zones.data ? (
          <Skeleton className="h-40 w-full" />
        ) : (
          <InstanceScanZonesCard
            zones={zones.data.items ?? []}
            canEdit={canEdit}
            onChanged={() => zones.mutate()}
          />
        )}
      </PageStack>
    </Main>
  )
}
