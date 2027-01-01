import { describe, expect, it } from 'vitest'
import { buildHealthTiles, PLATFORM_SENSORS_URL, schemaDate } from '../lib/installation-health'
import { resolveNamedVars } from '../lib/named-vars'
import { buildAttention, buildSystemAttention, mergeAttention } from '../lib/attention'
import type { AdminOverview, AdminSystem } from '../types'

function overview(sensors = { total: 3, online: 3, offline: 0 }, schema = {}): AdminOverview {
  return {
    organizations: { total: 0, without_owner: 0, without_owner_sample: [] },
    security: {
      break_glass_sign_ins_7d: 0,
      failed_admin_actions_24h: 0,
      break_glass_tests_overdue: 0,
    },
    platform: {
      schema_version: 20261102020530,
      schema_shipped: 20261102020530,
      schema_dirty: false,
      schema_known: true,
      platform_sensors: sensors,
      ...schema,
    },
  } as unknown as AdminOverview
}

function system(over: Partial<AdminSystem> = {}): AdminSystem {
  return {
    services: [
      { name: 'api', configured: true, ok: true, latency_ms: 0 },
      { name: 'postgres', configured: true, ok: true, latency_ms: 1 },
      { name: 'redis', configured: true, ok: true, latency_ms: 1 },
      { name: 'web', configured: false, ok: false, latency_ms: 0 },
      { name: 'sensors', configured: true, ok: false, latency_ms: 0, code: 'unhealthy', detail: 0 },
    ],
    storage: {
      volumes: [
        {
          name: 'attachments',
          ok: true,
          total_bytes: 100,
          used_bytes: 84,
          free_bytes: 16,
          free_ratio: 0.16,
          level: 1,
        },
        {
          name: 'sensor-ca',
          ok: true,
          total_bytes: 100,
          used_bytes: 84,
          free_bytes: 16,
          free_ratio: 0.16,
          level: 1,
        },
      ],
      database_bytes: 1,
      database_ok: true,
    },
    backup: { reported: false, level: 0 },
    certificates: [],
    version: { running: 'v1' },
    level: 1,
    checked_at: '2026-11-02T00:00:00Z',
    ...over,
  }
}

const tile = (tiles: ReturnType<typeof buildHealthTiles>, key: string) =>
  tiles.find((t) => t.key === key)!

describe('installation health strip', () => {
  it('has five tiles, each with a state in words and a page to open', () => {
    const tiles = buildHealthTiles(overview(), system())
    expect(tiles.map((t) => t.key)).toEqual([
      'services',
      'storage',
      'backup',
      'sensors',
      'database',
    ])
    for (const t of tiles) {
      expect(t.state).toBeTruthy()
      expect(t.href.startsWith('/')).toBe(true)
    }
  })

  it('does not call content packs without files a service that is not answering', () => {
    const sys = system()
    sys.services.push({
      name: 'content_packs',
      configured: true,
      ok: false,
      latency_ms: 0,
      code: 'missing_files',
      detail: 2,
    })
    expect(tile(buildHealthTiles(overview(), sys), 'services').tone).toBe('success')
  })

  it('counts only configured services and leaves sensors to their own tile', () => {
    const ok = tile(buildHealthTiles(overview(), system()), 'services')
    expect(ok).toMatchObject({ tone: 'success', vars: { count: 3 } })
    const down = system()
    down.services[2] = { ...down.services[2], ok: false, code: 'unreachable' }
    expect(tile(buildHealthTiles(overview(), down), 'services')).toMatchObject({
      tone: 'destructive',
      vars: { count: 1, names: 'Redis' },
    })
  })

  it('shows the lowest volume, an unreported backup as muted, and links sensors to their page', () => {
    const tiles = buildHealthTiles(overview({ total: 3, online: 0, offline: 3 }), system())
    expect(tile(tiles, 'storage')).toMatchObject({ tone: 'warning', vars: { percent: 16 } })
    expect(tile(tiles, 'backup')).toMatchObject({ tone: 'muted', state: 'Not reported' })
    expect(tile(tiles, 'sensors')).toMatchObject({
      tone: 'destructive',
      href: PLATFORM_SENSORS_URL,
      vars: { online: 0, total: 3 },
    })
    expect(
      tile(buildHealthTiles(overview({ total: 0, online: 0, offline: 0 }), system()), 'sensors')
        .tone
    ).toBe('muted')
  })

  it('names the fullest volume in words, not by its key', () => {
    const storage = tile(buildHealthTiles(overview(), system()), 'storage')
    const t = (key: string, fallback?: string) =>
      key === 'admin.system.volume.attachments' ? 'Attachments' : (fallback ?? key)
    expect(resolveNamedVars(t, storage.vars, storage.named)?.name).toMatch(/^[A-Z][a-z ]+$/)
  })

  it('reads the schema version as the time of its last change', () => {
    expect(tile(buildHealthTiles(overview(), system()), 'database').vars).toEqual({
      date: '2026-11-02 02:05 UTC',
    })
    expect(schemaDate(7)).toBe('7')
  })

  it('reads the schema state: in sync, behind, stopped midway', () => {
    expect(tile(buildHealthTiles(overview(), system()), 'database').tone).toBe('success')
    expect(
      tile(
        buildHealthTiles(overview(undefined, { schema_version: 1, schema_shipped: 2 }), system()),
        'database'
      )
    ).toMatchObject({ tone: 'destructive', state: 'Behind this release' })
    expect(
      tile(buildHealthTiles(overview(undefined, { schema_dirty: true }), system()), 'database')
        .state
    ).toBe('Migration stopped midway')
  })
})

describe('system attention copy', () => {
  it('does not send a person to an empty list of platform sensors', () => {
    const row = (total?: number) =>
      buildSystemAttention(system(), total).find((i) => i.id === 'sensors-all-offline')
    expect(row(0)).toMatchObject({
      href: '/health?tab=work',
      actionKey: 'admin.attention.seeWork',
    })
    expect(row(2)?.href).toBe(`${PLATFORM_SENSORS_URL}?status=offline`)
    // The overview has not answered yet.
    expect(row()?.href).toBe(`${PLATFORM_SENSORS_URL}?status=offline`)
  })

  it('says no sensor is online instead of calling sensors a service', () => {
    const items = buildSystemAttention(system())
    expect(items.find((i) => i.id === 'sensors-all-offline')).toMatchObject({
      severity: 'critical',
      title: 'No sensor of any organization or the platform is online',
    })
    expect(items.some((i) => i.id === 'service-down-sensors')).toBe(false)
  })

  it('shows one row when every sensor is offline', () => {
    const merged = mergeAttention(
      buildAttention(overview({ total: 4, online: 0, offline: 1 }), 'readonly'),
      buildSystemAttention(system())
    ).map((i) => i.id)
    expect(merged).toContain('sensors-all-offline')
    expect(merged).not.toContain('platform-sensors-offline')
  })

  it('counts the sensors that are not online from the figure the strip shows', () => {
    const row = buildAttention(overview({ total: 4, online: 0, offline: 1 }), 'readonly').find(
      (i) => i.id === 'platform-sensors-offline'
    )
    expect(row?.vars).toMatchObject({ offline: 4, total: 4 })
  })

  it('reports volumes of one filesystem once, naming them all', () => {
    const storage = buildSystemAttention(system()).filter(
      (i) => i.titleKey === 'admin.attention.storage.title'
    )
    expect(storage).toHaveLength(1)
    expect(storage[0].vars?.name).toBe('attachments, sensor-ca')
    const t = (key: string, fallback?: string) =>
      ({
        'admin.system.volume.attachments': 'Attachments',
        'admin.system.volume.sensor-ca': 'Sensor certificate authority',
      })[key] ??
      fallback ??
      key
    expect(resolveNamedVars(t, storage[0].vars, storage[0].named)?.name).toBe(
      'Attachments, Sensor certificate authority'
    )
  })
})
