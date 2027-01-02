import type { SensorState } from '@/lib/api/sensor-types'

/**
 * Removed sensors are read and listed apart from the fleet, so the "Removed"
 * state filter stands alone: choosing it drops the other states, and choosing
 * another state leaves it.
 */
export function nextStateFilter(current: SensorState[], next: SensorState[]): SensorState[] {
  if (!next.includes('revoked')) return next
  if (!current.includes('revoked')) return ['revoked']
  return next.length > 1 ? next.filter((s) => s !== 'revoked') : next
}
