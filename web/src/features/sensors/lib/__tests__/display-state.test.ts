import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/sensors.json'
import vi from '@/lib/i18n/dictionaries/vi/sensors.json'
import type { Sensor } from '@/lib/api/sensor-types'

import { displayOf, listSummary, sortForList } from '../display-state'

const NOW = Date.parse('2026-12-31T12:00:00Z')
const ago = (seconds: number) => new Date(NOW - seconds * 1000).toISOString()

function sensor(name: string, over: Partial<Sensor> = {}): Sensor {
  return {
    id: name,
    tenant_id: 't',
    name,
    type: 'worker',
    status: 'active',
    health: 'online',
    execution_mode: 'daemon',
    state: 'online',
    display_state: 'working',
    last_seen_at: ago(10),
    created_at: ago(86_400 * 30),
    ...over,
  } as Sensor
}

const offline = (name: string, seconds = 2 * 86_400, over: Partial<Sensor> = {}) =>
  sensor(name, {
    state: 'offline',
    display_state: 'offline',
    health: 'offline',
    last_seen_at: ago(seconds),
    ...over,
  })

const zone = (name: string, ...ids: string[]) => ({ id: name, name, sensor_ids: ids })

describe('displayOf', () => {
  it('takes the state and the one reason the API computed', () => {
    const s = sensor('a', { display_state: 'needs_attention', top_reason: 'no_tools' })
    expect(displayOf(s, NOW)).toEqual({
      state: 'needs_attention',
      reason: 'no_tools',
      exact: 'online',
      computed: true,
    })
  })

  // An older API sends no display_state: the page keeps the exact state name.
  it.each([
    ['online', 'working'],
    ['idle', 'working'],
    ['degraded', 'needs_attention'],
    ['late', 'needs_attention'],
    ['stale', 'needs_attention'],
    ['refused', 'needs_attention'],
    ['offline', 'offline'],
    ['never_connected', 'offline'],
    ['disabled', 'paused'],
    ['revoked', 'removed'],
  ] as const)('falls back from the exact state %s to %s', (state, want) => {
    const s = sensor('a', { state, display_state: undefined })
    expect(displayOf(s, NOW)).toMatchObject({ state: want, exact: state, computed: false })
  })
})

describe('sortForList', () => {
  it('puts offline first, then needs attention, then the rest by name', () => {
    const rows = [
      sensor('charlie'),
      sensor('bravo', { display_state: 'paused', status: 'disabled', state: 'disabled' }),
      sensor('yankee', { display_state: 'needs_attention', state: 'degraded' }),
      offline('zulu'),
      sensor('alpha'),
      offline('mike'),
    ]
    expect(sortForList(rows, NOW).map((s) => s.name)).toEqual([
      'mike',
      'zulu',
      'yankee',
      'alpha',
      'bravo',
      'charlie',
    ])
  })
})

describe('listSummary', () => {
  it('says nothing with no sensor', () => {
    expect(listSummary([], [], NOW)).toEqual({ kind: 'none' })
  })

  it.each([1, 3])('is all good with %i healthy sensors', (n) => {
    const rows = Array.from({ length: n }, (_, i) => sensor(`s${i}`))
    expect(listSummary(rows, [zone('hcm', 's0')], NOW)).toMatchObject({
      kind: 'all_good',
      working: n,
      zones: 1,
    })
  })

  it('names the zone that cannot be scanned and its sensor', () => {
    const rows = [
      offline('du-phong-01'),
      sensor('ok'),
      sensor('bad', { display_state: 'needs_attention', state: 'degraded' }),
    ]
    const got = listSummary(rows, [zone('Recovery', 'du-phong-01'), zone('HCM', 'ok', 'bad')], NOW)
    expect(got).toMatchObject({
      kind: 'zone_down',
      zones: ['Recovery'],
      sensor: { name: 'du-phong-01' },
      offline: 0,
      attention: 1,
    })
  })

  it('says a zone has no sensor', () => {
    const got = listSummary([sensor('a')], [zone('HCM', 'a'), zone('Lab')], NOW)
    expect(got).toMatchObject({
      kind: 'zone_down',
      zones: ['Lab'],
      sensor: null,
      offline: 0,
      attention: 0,
    })
  })

  it('counts 10 of 14 offline while every zone still has a sensor', () => {
    const rows = [
      ...Array.from({ length: 10 }, (_, i) => offline(`off${i}`)),
      ...Array.from({ length: 4 }, (_, i) => sensor(`up${i}`)),
    ]
    const got = listSummary(rows, [zone('HCM', 'off0', 'up0')], NOW)
    expect(got).toMatchObject({ kind: 'offline', total: 14, attention: 0 })
    expect(got.kind === 'offline' && got.offline).toHaveLength(10)
  })

  it('links the sensors that need attention', () => {
    const rows = [sensor('a'), sensor('b', { display_state: 'needs_attention' })]
    expect(listSummary(rows, [], NOW)).toMatchObject({ kind: 'attention', count: 1 })
  })

  it('is all good with a paused sensor beside a working one', () => {
    const rows = [sensor('a'), sensor('p', { display_state: 'paused', status: 'disabled' })]
    expect(listSummary(rows, [], NOW)).toMatchObject({ kind: 'all_good', working: 1, paused: 1 })
  })

  it('is all good when the only news is an available update', () => {
    const rows = [sensor('a', { version_status: 'update_available' })]
    expect(listSummary(rows, [], NOW)).toMatchObject({ kind: 'all_good', working: 1 })
  })

  it('shows a sensor approved a minute ago as connecting, not a problem', () => {
    const rows = [
      sensor('new', {
        state: 'never_connected',
        display_state: 'connecting',
        last_seen_at: undefined,
        created_at: ago(60),
      }),
    ]
    expect(listSummary(rows, [], NOW)).toMatchObject({ kind: 'all_good', connecting: 1 })
  })
})

// A zone is covered only by a sensor the API says can scan now (`can_scan`).
describe('listSummary: zones with no sensor that can scan', () => {
  const dmz = zone('DMZ', 'dmz-01', 'dmz-02')
  const hcm = zone('HCM', 'ok')
  const cannot = (name: string, over: Partial<Sensor> = {}) =>
    sensor(name, { display_state: 'needs_attention', can_scan: false, ...over })
  const paused = (name: string) =>
    sensor(name, {
      status: 'disabled',
      state: 'disabled',
      display_state: 'paused',
      can_scan: false,
    })

  it('names DMZ: no local policy on one sensor, a full disk on the other', () => {
    const rows = [
      cannot('dmz-01', { state: 'degraded', top_reason: 'no_local_policy' }),
      cannot('dmz-02', { state: 'degraded', top_reason: 'stopped_claiming' }),
      sensor('ok', { can_scan: true }),
      offline('da-nang-01', undefined, { can_scan: false }),
    ]
    expect(listSummary(rows, [dmz, hcm], NOW)).toMatchObject({
      kind: 'zone_down',
      zones: ['DMZ'],
      sensor: { name: 'dmz-01' },
      offline: 1,
      attention: 1,
    })
  })

  it('names a zone whose only sensor a person paused', () => {
    const rows = [paused('p'), sensor('ok', { can_scan: true })]
    expect(listSummary(rows, [zone('Lab', 'p'), hcm], NOW)).toMatchObject({
      kind: 'zone_down',
      zones: ['Lab'],
      sensor: { name: 'p' },
    })
  })

  it('names a zone whose only sensor does passive work', () => {
    const rows = [sensor('look', { can_scan: false }), sensor('ok', { can_scan: true })]
    expect(listSummary(rows, [zone('Edge', 'look'), hcm], NOW)).toMatchObject({
      kind: 'zone_down',
      zones: ['Edge'],
      sensor: { name: 'look' },
    })
  })

  it('has no zone to name when sensors outside every zone are lost', () => {
    const rows = [
      offline('stray', undefined, { can_scan: false }),
      sensor('ok', { can_scan: true }),
    ]
    expect(listSummary(rows, [hcm], NOW)).toMatchObject({ kind: 'offline', total: 2 })
  })

  it('covers a zone with one good sensor left', () => {
    const rows = [cannot('dmz-01'), sensor('dmz-02', { can_scan: true }), offline('stray')]
    expect(listSummary(rows, [dmz], NOW)).toMatchObject({ kind: 'offline', attention: 1 })
  })
})

// The sentence and the list's state filter count the same sensors.
describe('listSummary: counts equal the filter counts', () => {
  const rows = [
    offline('a', undefined, { can_scan: false }),
    offline('b'),
    offline('c'),
    sensor('d', { display_state: 'needs_attention', can_scan: false }),
    sensor('e', { display_state: 'needs_attention' }),
    sensor('f'),
  ]
  const filtered = (state: string) => rows.filter((s) => displayOf(s, NOW).state === state).length

  it.each([
    ['an offline sensor', 'a'],
    ['a sensor that needs attention', 'd'],
  ])('when the sentence names %s of the zone', (_, id) => {
    const got = listSummary(rows, [zone('Z', id)], NOW)
    if (got.kind !== 'zone_down') throw new Error(got.kind)
    const named = displayOf(got.sensor as Sensor, NOW).state
    expect(got.offline + (named === 'offline' ? 1 : 0)).toBe(filtered('offline'))
    expect(got.attention + (named === 'needs_attention' ? 1 : 0)).toBe(filtered('needs_attention'))
  })

  it('when no zone is down', () => {
    const got = listSummary(rows, [], NOW)
    if (got.kind !== 'offline') throw new Error(got.kind)
    expect(got.offline).toHaveLength(filtered('offline'))
    expect(got.attention).toBe(filtered('needs_attention'))
  })
})

describe('reason texts', () => {
  const dir = join(process.cwd(), '../server/pkg/domain/sensor')
  const server = readdirSync(dir)
    .filter((f) => f.endsWith('.go') && !f.endsWith('_test.go'))
    .map((f) => readFileSync(join(dir, f), 'utf8'))
    .join('\n')
  const codes = [
    ...server.matchAll(/(?:HealthReasonCode|TopReason[A-Za-z]+\s+TopReason)\s*=\s*"([a-z_]+)"/g),
  ].map((m) => m[1])

  it('reads the server list', () => {
    expect(codes.length).toBeGreaterThanOrEqual(25)
  })

  // Every reason the server can send is said in both languages, with what to do.
  it.each(codes)('has English and Vietnamese words and a fix for %s', (code) => {
    for (const dict of [en, vi] as Record<string, string>[]) {
      expect(dict[`sensors.reason.${code}`], `sensors.reason.${code}`).toBeTruthy()
      expect(dict[`sensors.reason.${code}.fix`], `sensors.reason.${code}.fix`).toBeTruthy()
    }
  })
})
