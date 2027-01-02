import type { Sensor } from '@/lib/api/sensor-types'

/**
 * What the viewer holds. Mirrors the API gates in
 * server/internal/infra/http/routes/scanning.go: update, rotate, activate,
 * pause and resume need sensors:write, removing (revoke) needs sensors:write
 * OR sensors:revoke (it only narrows access), delete needs sensors:delete.
 */
export interface SensorActionPerms {
  write: boolean
  revoke: boolean
  delete: boolean
  /**
   * Whether the organization still allows bearer API keys (GET
   * /sensors/identity-policy). Rotating mints a bearer key, so the API refuses
   * it when they are not allowed. Unknown (undefined) counts as allowed.
   */
  bearerKeys?: boolean
}

export interface SensorActions {
  view: boolean
  edit: boolean
  rotate: boolean
  pause: boolean
  resume: boolean
  remove: boolean
  deleteForGood: boolean
}

/**
 * The lifecycle actions one sensor offers to one viewer. One place for the
 * row menu, the detail drawer and the edit dialog so they cannot drift from
 * the API state machine: a removed sensor (status "revoked") is terminal and
 * can only be deleted for good, Resume applies to a paused sensor (or one
 * disabled before pausing existed), and only a sensor with a bearer key in an
 * organization that allows them can rotate.
 */
export function sensorActions(
  sensor: Pick<Sensor, 'status' | 'auth_kind' | 'paused_at'>,
  perms: SensorActionPerms
): SensorActions {
  const removed = sensor.status === 'revoked'
  const paused = !removed && !!sensor.paused_at
  return {
    view: true,
    edit: perms.write && !removed,
    // "Rotate key" issues a new bearer API key. A key-bound sensor has no API
    // key (it pairs again instead), and an organization that allows no bearer
    // keys refuses every new one (sensor service RegenerateAPIKey).
    rotate:
      perms.write && !removed && sensor.auth_kind !== 'key_bound' && perms.bearerKeys !== false,
    pause: perms.write && sensor.status === 'active' && !paused,
    resume: perms.write && (paused || sensor.status === 'disabled'),
    remove: (perms.write || perms.revoke) && !removed,
    deleteForGood: perms.delete && removed,
  }
}
