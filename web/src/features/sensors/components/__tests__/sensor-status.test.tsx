import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'

import type { Sensor } from '@/lib/api/sensor-types'

import { SensorStatusLine, SensorStatusPill } from '../sensor-status'

const NOW = new Date('2026-10-31T12:00:00Z').getTime()

const sensor = (over: Partial<Sensor>): Sensor =>
  ({
    id: 's1',
    name: 'edge',
    status: 'active',
    health: 'online',
    execution_mode: 'daemon',
    last_seen_at: new Date(NOW - 2 * 86_400_000).toISOString(),
    created_at: '2026-10-01T00:00:00Z',
    health_reasons: [],
    ...over,
  }) as Sensor

function show(over: Partial<Sensor>) {
  const props = { sensor: sensor(over), now: NOW, channel: {} }
  return render(
    <div>
      <SensorStatusPill {...props} />
      <SensorStatusLine {...props} />
    </div>
  ).container
}

describe('sensor status', () => {
  it('says only Working when nothing is to be done', () => {
    const el = show({ state: 'online', display_state: 'working' })
    expect(el.textContent).toBe('Working')
  })

  it('says Needs attention and the one reason the API chose', () => {
    const el = show({
      state: 'degraded',
      display_state: 'needs_attention',
      top_reason: 'stopped_claiming',
    })
    expect(el.textContent).toContain('Needs attention')
    expect(el.querySelector('[data-slot="sensor-reason"]')).toHaveTextContent(
      'Disk full, takes no new jobs'
    )
  })

  it('counts the results waiting on a sensor that is too old', () => {
    const el = show({
      state: 'refused',
      display_state: 'needs_attention',
      top_reason: 'version_unsupported',
      outbox: { pending_count: 3 } as Sensor['outbox'],
    })
    expect(el).toHaveTextContent('Version too old, 3 results waiting')
  })

  it('says since when a sensor has been offline', () => {
    const el = show({ state: 'offline', display_state: 'offline' })
    expect(el).toHaveTextContent('Offline')
    const line = el.querySelector('[data-slot="sensor-state-detail"]')
    expect(line).toHaveTextContent('For 2 days')
    // The full date and time on hover.
    expect(line?.getAttribute('title')).toMatch(/Oct 29, 2026/)
  })

  it('says until when a sensor is paused', () => {
    const until = show({
      state: 'online',
      display_state: 'paused',
      paused_at: '2026-10-31T11:00:00Z',
      paused_until: '2026-11-01T11:00:00Z',
    })
    expect(until.querySelector('[data-slot="sensor-state-detail"]')?.textContent).toMatch(
      /^Until .*2026/
    )
    const open = show({
      state: 'online',
      display_state: 'paused',
      paused_at: '2026-10-31T11:00:00Z',
    })
    expect(open.querySelector('[data-slot="sensor-state-detail"]')).toHaveTextContent(
      'Until resumed'
    )
  })

  it('uses the message of the API for a reason newer than this page', () => {
    const el = show({
      state: 'degraded',
      display_state: 'needs_attention',
      top_reason: 'brand_new_code',
      health_reasons: [{ code: 'brand_new_code', severity: 'warning', message: 'Something new.' }],
    })
    expect(el).toHaveTextContent('Something new.')
    expect(el.textContent).not.toContain('sensors.reason')
  })

  it('keeps the exact state name against an API that sends no display state', () => {
    const el = show({ state: 'stale' })
    expect(el).toHaveTextContent('Stale')
    expect(el).toHaveTextContent(/last heartbeat/)
  })
})
