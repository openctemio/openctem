'use client'

/**
 * After the approval, the same for every way to add a sensor: what still
 * stops it from scanning, and whether it is online.
 */

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { useSensor } from '@/lib/api/sensor-hooks'
import type { Sensor } from '@/lib/api/sensor-types'

import { FIRST_HEARTBEAT_POLL_MS } from './sensor-install-flow'
import { SensorReadinessChecklist } from './sensor-readiness'

/**
 * Poll the approved sensor until its first heartbeat. Module scope: SWR
 * restarts its timer whenever `refreshInterval` changes identity.
 */
function sensorSeenInterval(s?: Sensor): number {
  return s?.last_seen_at ? 0 : FIRST_HEARTBEAT_POLL_MS
}

export function InstallResult({
  sensorId,
  onOpenSensor,
  onDone,
}: {
  sensorId: string
  onOpenSensor?: (s: Sensor) => void
  onDone?: () => void
}) {
  const { t } = useTranslation()
  const { data: sensor } = useSensor(sensorId, { refreshInterval: sensorSeenInterval })
  const online = !!sensor?.last_seen_at
  return (
    <>
      <SensorReadinessChecklist sensorId={sensorId} />
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3 text-sm">
        <span aria-live="polite">
          {online
            ? t('sensors.onboard.online', undefined, { name: sensor?.name ?? '' })
            : t('sensors.onboard.approvedWaiting')}
        </span>
        <div className="flex gap-2">
          {online && sensor && onOpenSensor && (
            <Button variant="outline" size="sm" onClick={() => onOpenSensor(sensor)}>
              {t('sensors.onboard.openSensor')}
            </Button>
          )}
          {onDone && (
            <Button size="sm" onClick={onDone}>
              {t('sensors.pair.done')}
            </Button>
          )}
        </div>
      </div>
    </>
  )
}
