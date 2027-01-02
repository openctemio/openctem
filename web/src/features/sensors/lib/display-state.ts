/**
 * What the sensors page says about a sensor and about the fleet
 * (server/docs/specs/sensors-page.md): the API's display state and one reason,
 * the order of the list, and the sentence above it.
 */
import type { Sensor, SensorDisplayState, SensorState } from '@/lib/api/sensor-types'
import type { ScanZone } from '@/lib/api/scan-zone-types'

import { canTakeJobs, sensorState, type FleetThresholds } from './sensor-state'

export interface SensorDisplay {
  state: SensorDisplayState
  /** The reason code to word, or "" when there is nothing to add. */
  reason: string
  /** The exact state, which stays as a filter and in the API. */
  exact: SensorState
  /** False against an older API: the page then keeps the exact state's name. */
  computed: boolean
}

const FALLBACK: Record<SensorState, SensorDisplayState> = {
  online: 'working',
  idle: 'working',
  degraded: 'needs_attention',
  late: 'needs_attention',
  stale: 'needs_attention',
  refused: 'needs_attention',
  offline: 'offline',
  never_connected: 'offline',
  disabled: 'paused',
  revoked: 'removed',
}

export function displayOf(
  sensor: Sensor,
  now: number,
  thresholds?: FleetThresholds
): SensorDisplay {
  const exact = sensorState(sensor, now, thresholds)
  if (!sensor.display_state) {
    return { state: FALLBACK[exact], reason: '', exact, computed: false }
  }
  return { state: sensor.display_state, reason: sensor.top_reason ?? '', exact, computed: true }
}

const RANK: Partial<Record<SensorDisplayState, number>> = { offline: 0, needs_attention: 1 }

/** The list's order: offline, needs attention, then the rest; by name inside each. */
export function sortRank(state: SensorDisplayState): number {
  return RANK[state] ?? 2
}

export function sortForList(
  sensors: Sensor[],
  now: number,
  thresholds?: FleetThresholds
): Sensor[] {
  return sensors
    .map((s) => ({ s, rank: sortRank(displayOf(s, now, thresholds).state) }))
    .sort((a, b) => a.rank - b.rank || a.s.name.localeCompare(b.s.name))
    .map((x) => x.s)
}

export type ListSummary =
  | { kind: 'none' }
  /** A zone no sensor can scan now: the one thing said first. */
  // `offline` and `attention` count the sensors besides the one named.
  | {
      kind: 'zone_down'
      zones: string[]
      sensor: Sensor | null
      offline: number
      attention: number
    }
  | { kind: 'offline'; offline: Sensor[]; total: number; attention: number }
  | { kind: 'attention'; count: number }
  | { kind: 'all_good'; working: number; zones: number; paused: number; connecting: number }

export function listSummary(
  sensors: Sensor[],
  zones: Pick<ScanZone, 'id' | 'name' | 'sensor_ids'>[],
  now: number,
  thresholds?: FleetThresholds
): ListSummary {
  const rows = sortForList(sensors, now, thresholds)
    .map((sensor) => ({ sensor, state: displayOf(sensor, now, thresholds).state }))
    .filter((r) => r.state !== 'removed')
  if (rows.length === 0) return { kind: 'none' }

  const count = (state: SensorDisplayState) => rows.filter((r) => r.state === state).length
  const ready = new Set(
    rows
      // The API's answer, which also knows the grant and the host's rules; an
      // older API sends none.
      .filter((r) => r.sensor.can_scan ?? canTakeJobs(r.sensor, now, thresholds))
      .map((r) => r.sensor.id)
  )
  const uncovered = zones
    .filter((z) => !z.sensor_ids.some((id) => ready.has(id)))
    .sort((a, b) => a.name.localeCompare(b.name))
  const offline = rows.filter((r) => r.state === 'offline').map((r) => r.sensor)
  const attention = count('needs_attention')

  if (uncovered.length > 0) {
    // The sensor to repair: the first of the first such zone, in list order.
    const named = rows.find((r) => uncovered[0].sensor_ids.includes(r.sensor.id))
    return {
      kind: 'zone_down',
      zones: uncovered.map((z) => z.name),
      sensor: named?.sensor ?? null,
      offline: offline.length - (named?.state === 'offline' ? 1 : 0),
      attention: attention - (named?.state === 'needs_attention' ? 1 : 0),
    }
  }
  if (offline.length > 0) return { kind: 'offline', offline, total: rows.length, attention }
  if (attention > 0) return { kind: 'attention', count: attention }
  return {
    kind: 'all_good',
    working: count('working'),
    zones: zones.length,
    paused: count('paused'),
    connecting: count('connecting'),
  }
}

/** The zone names of every sensor in one, "A, B" for a sensor in several. */
export function zoneNamesBySensor(
  zones: Pick<ScanZone, 'name' | 'sensor_ids'>[]
): Map<string, string> {
  const names = new Map<string, string>()
  for (const zone of [...zones].sort((a, b) => a.name.localeCompare(b.name))) {
    for (const id of zone.sensor_ids) {
      const had = names.get(id)
      names.set(id, had ? `${had}, ${zone.name}` : zone.name)
    }
  }
  return names
}
