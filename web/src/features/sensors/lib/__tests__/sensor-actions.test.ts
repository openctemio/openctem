import { describe, expect, it } from 'vitest'
import { sensorActions, type SensorActionPerms } from '../sensor-actions'

const none: SensorActionPerms = { write: false, revoke: false, delete: false }
const admin: SensorActionPerms = { write: true, revoke: true, delete: true }

const names = ['edit', 'rotate', 'pause', 'resume', 'remove', 'deleteForGood'] as const
const offered = (status: string, perms: SensorActionPerms, paused_at?: string) => {
  const a = sensorActions({ status: status as never, paused_at }, perms)
  return names.filter((n) => a[n])
}
const PAUSED = '2026-12-01T00:00:00Z'

// Pinned to server/internal/infra/http/routes/scanning.go: update, regenerate-key,
// activate, pause and resume need sensors:write; revoke (Remove) needs
// sensors:write OR sensors:revoke; delete needs sensors:delete, and the console
// only deletes a sensor that is already removed.
describe('sensorActions', () => {
  it('always offers view and nothing else without permissions', () => {
    for (const s of ['active', 'disabled', 'pending', 'revoked']) {
      expect(offered(s, none)).toEqual([])
      expect(sensorActions({ status: s as never }, none).view).toBe(true)
    }
  })

  it('offers Pause only for a sensor in use that is not paused', () => {
    expect(offered('active', admin)).toContain('pause')
    expect(offered('active', admin, PAUSED)).not.toContain('pause')
    for (const s of ['disabled', 'pending', 'revoked'])
      expect(offered(s, admin)).not.toContain('pause')
  })

  it('offers Resume for a paused sensor and for one disabled before pause existed', () => {
    expect(offered('active', admin, PAUSED)).toContain('resume')
    expect(offered('disabled', admin)).toContain('resume')
    for (const s of ['active', 'pending', 'revoked'])
      expect(offered(s, admin)).not.toContain('resume')
  })

  it('lets sensors:revoke alone remove, but not edit, pause or rotate', () => {
    expect(offered('active', { ...none, revoke: true })).toEqual(['remove'])
  })

  it('lets sensors:write remove without sensors:revoke', () => {
    expect(offered('active', { ...none, write: true })).toContain('remove')
  })

  it('never offers Delete for good on a sensor in use', () => {
    expect(offered('active', { ...none, delete: true })).toEqual([])
    expect(offered('disabled', admin)).not.toContain('deleteForGood')
  })

  it('offers a removed sensor only View and Delete for good', () => {
    expect(offered('revoked', admin)).toEqual(['deleteForGood'])
    expect(offered('revoked', { ...admin, delete: false })).toEqual([])
  })

  it('offers Rotate key only for a bearer key the organization still allows', () => {
    const rotate = (auth_kind: 'bearer' | 'key_bound' | undefined, bearerKeys?: boolean) =>
      sensorActions({ status: 'active', auth_kind }, { ...admin, bearerKeys }).rotate
    expect(rotate('bearer')).toBe(true)
    expect(rotate(undefined)).toBe(true)
    expect(rotate('bearer', true)).toBe(true)
    // A key-bound sensor has no API key: it pairs again instead.
    expect(rotate('key_bound')).toBe(false)
    // The API refuses a new bearer key when the organization requires key-bound identity.
    expect(rotate('bearer', false)).toBe(false)
  })
})
