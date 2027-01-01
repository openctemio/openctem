import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { Sensor } from '@/lib/api/sensor-types'

import type { ListSummary } from '../../lib/display-state'
import { SensorSummary } from '../sensor-summary'

const NOW = new Date('2026-10-31T12:00:00Z').getTime()
const spare = {
  id: 's1',
  name: 'spare-01',
  status: 'active',
  health: 'offline',
  state: 'offline',
  display_state: 'offline',
  execution_mode: 'daemon',
  last_seen_at: new Date(NOW - 2 * 86_400_000).toISOString(),
} as Sensor

function show(summary: ListSummary, zones = 2) {
  const handlers = { onOpenSensor: vi.fn(), onOpenZones: vi.fn(), onShowAttention: vi.fn() }
  const view = render(<SensorSummary summary={summary} zones={zones} now={NOW} {...handlers} />)
  return { ...view, handlers }
}

describe('SensorSummary', () => {
  it('says all is well with how many work and what can be scanned', () => {
    const { container } = show({
      kind: 'all_good',
      working: 3,
      zones: 2,
      paused: 0,
      connecting: 0,
    })
    expect(container.textContent).toBe('All good. 3 sensors working, 2 zones can be scanned.')
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('names the zone that cannot be scanned, why, and offers one fix', async () => {
    const { handlers } = show({ kind: 'zone_down', zones: ['Recovery'], sensor: spare, others: 6 })
    expect(screen.getByRole('alert')).toHaveTextContent(
      'No sensor left can scan Recovery. spare-01 has been offline for 2 days. 6 more need attention.'
    )
    expect(screen.getAllByRole('button')).toHaveLength(1)
    await userEvent.click(screen.getByRole('button', { name: 'Fix spare-01' }))
    expect(handlers.onOpenSensor).toHaveBeenCalledWith(spare)
  })

  it('says a working sensor that may not scan cannot scan', () => {
    const look = {
      ...spare,
      name: 'look-01',
      state: 'online',
      display_state: 'working',
      can_scan: false,
    } as Sensor
    show({ kind: 'zone_down', zones: ['Edge'], sensor: look, others: 0 })
    expect(screen.getByRole('alert')).toHaveTextContent(
      'No sensor left can scan Edge. look-01 cannot scan.'
    )
  })

  it('sends a zone with no sensor to the scan zones', async () => {
    const { handlers } = show({ kind: 'zone_down', zones: ['A', 'B'], sensor: null, others: 0 })
    expect(screen.getByRole('alert')).toHaveTextContent(
      'No sensor left can scan A +1. It has no sensor.'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Open scan zones' }))
    expect(handlers.onOpenZones).toHaveBeenCalled()
  })

  it('counts the offline sensors and says the zones still hold', async () => {
    const offline = Array.from({ length: 6 }, (_, i) => ({ ...spare, id: `s${i}` }))
    const { handlers } = show({ kind: 'offline', offline, total: 300, attention: 0 })
    expect(screen.getByRole('status')).toHaveTextContent(
      '6 of 300 sensors are offline. Every zone still has another sensor.'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Show them' }))
    expect(handlers.onShowAttention).toHaveBeenCalled()
  })

  it('says nothing without a sensor', () => {
    const { container } = show({ kind: 'none' })
    expect(container).toBeEmptyDOMElement()
  })
})
