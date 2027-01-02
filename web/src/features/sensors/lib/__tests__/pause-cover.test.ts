import { describe, expect, it } from 'vitest'

import type { Sensor } from '@/lib/api/sensor-types'

import { pauseCover } from '../pause-cover'

const NOW = new Date('2026-12-01T10:00:00Z').getTime()
const seen = new Date(NOW - 10_000).toISOString()
const sensor = (id: string, extra: Partial<Sensor> = {}) =>
  ({ id, name: id, status: 'active', last_seen_at: seen, ...extra }) as Sensor
const zone = (name: string, ...sensor_ids: string[]) => ({ id: name, name, sensor_ids })

describe('pauseCover', () => {
  it('names the other sensors that still scan each zone of the paused one', () => {
    const fleet = [sensor('a'), sensor('b'), sensor('c')]
    const zones = [zone('Hanoi', 'a', 'b'), zone('Hue', 'a'), zone('Saigon', 'c')]
    expect(pauseCover([fleet[0]], fleet, zones, NOW)).toEqual([
      { zone: 'Hanoi', others: ['b'] },
      { zone: 'Hue', others: [] },
    ])
  })

  it('does not count a sensor that takes no job', () => {
    const fleet = [
      sensor('a'),
      sensor('paused', { paused_at: seen }),
      sensor('off', { status: 'disabled' }),
      sensor('gone', { last_seen_at: '2026-01-01T00:00:00Z' }),
    ]
    const zones = [zone('Hanoi', 'a', 'paused', 'off', 'gone')]
    expect(pauseCover([fleet[0]], fleet, zones, NOW)).toEqual([{ zone: 'Hanoi', others: [] }])
  })

  it('does not count a sensor the server says cannot scan', () => {
    const fleet = [sensor('a'), sensor('old', { can_scan: false })]
    expect(pauseCover([fleet[0]], fleet, [zone('Hanoi', 'a', 'old')], NOW)).toEqual([
      { zone: 'Hanoi', others: [] },
    ])
  })

  it('does not count another sensor of the same selection', () => {
    const fleet = [sensor('a'), sensor('b')]
    expect(pauseCover(fleet, fleet, [zone('Hanoi', 'a', 'b')], NOW)).toEqual([
      { zone: 'Hanoi', others: [] },
    ])
  })

  it('says nothing for a sensor in no zone', () => {
    expect(pauseCover([sensor('a')], [sensor('a')], [], NOW)).toEqual([])
  })
})
