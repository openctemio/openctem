import type { Sensor } from '@/lib/api/sensor-types'
import type { ScanZone } from '@/lib/api/scan-zone-types'

import { canTakeJobs, type FleetThresholds } from './sensor-state'

/** One scan zone of the sensors being paused and who else scans it. */
export interface ZoneCover {
  zone: string
  others: string[]
}

/**
 * Who scans instead while `pausing` are paused: for each of their zones, the
 * names of the zone's other sensors that can scan now (the API's answer; an
 * older API sends none).
 */
export function pauseCover(
  pausing: readonly Pick<Sensor, 'id'>[],
  fleet: readonly Sensor[],
  zones: readonly Pick<ScanZone, 'name' | 'sensor_ids'>[],
  now: number,
  thresholds?: FleetThresholds
): ZoneCover[] {
  const ids = new Set(pausing.map((s) => s.id))
  const ready = fleet.filter(
    (s) =>
      !ids.has(s.id) &&
      s.status === 'active' &&
      !s.paused_at &&
      (s.can_scan ?? canTakeJobs(s, now, thresholds))
  )
  return zones
    .filter((z) => z.sensor_ids.some((id) => ids.has(id)))
    .map((z) => ({
      zone: z.name,
      others: ready.filter((s) => z.sensor_ids.includes(s.id)).map((s) => s.name),
    }))
}
