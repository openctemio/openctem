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

function show(summary: ListSummary, zones = 2, canWrite = true) {
  const handlers = {
    onOpenSensor: vi.fn(),
    onOpenZones: vi.fn(),
    onShowAttention: vi.fn(),
    onResume: vi.fn(),
  }
  const view = render(
    <SensorSummary summary={summary} zones={zones} now={NOW} canWrite={canWrite} {...handlers} />
  )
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
    const { handlers } = show({
      kind: 'zone_down',
      zones: ['Recovery'],
      sensor: spare,
      offline: 2,
      attention: 1,
    })
    expect(screen.getByRole('alert')).toHaveTextContent(
      'No sensor left can scan Recovery. spare-01 has been offline for 2 days. 2 other sensors offline, 1 other sensor needs attention.'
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
    show({ kind: 'zone_down', zones: ['Edge'], sensor: look, offline: 0, attention: 0 })
    expect(screen.getByRole('alert')).toHaveTextContent(
      'No sensor left can scan Edge. look-01 cannot scan.'
    )
  })

  it('sends a zone with no sensor to the scan zones', async () => {
    const { handlers } = show({
      kind: 'zone_down',
      zones: ['A', 'B'],
      sensor: null,
      offline: 0,
      attention: 0,
    })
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

  it('counts each state by its own word and leaves out a zero', () => {
    const named = { ...spare, state: 'online', display_state: 'needs_attention' } as Sensor
    const both = show({ kind: 'zone_down', zones: ['A'], sensor: named, offline: 2, attention: 1 })
    expect(both.container.textContent).toContain(
      '2 sensors offline, 1 other sensor needs attention.'
    )
    both.unmount()
    const one = show({ kind: 'zone_down', zones: ['A'], sensor: named, offline: 2, attention: 0 })
    expect(one.container.textContent).toContain('2 sensors offline.')
    expect(one.container.textContent).not.toContain('other sensor')
    one.unmount()
    const many = show({ kind: 'offline', offline: [spare, spare], total: 12, attention: 1 })
    expect(many.container.textContent).toContain(
      '2 of 12 sensors are offline. Every zone still has another sensor. 1 other sensor needs attention.'
    )
  })

  it('offers only to open the sensor to someone who may not change it', async () => {
    const summary: ListSummary = {
      kind: 'zone_down',
      zones: ['Recovery'],
      sensor: spare,
      offline: 0,
      attention: 0,
    }
    const { handlers } = show(summary, 2, false)
    expect(screen.queryByRole('button', { name: 'Fix spare-01' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Open spare-01' }))
    expect(handlers.onOpenSensor).toHaveBeenCalledWith(spare)
  })

  it('says until when the only sensor of a zone is paused and offers to resume it', async () => {
    const held = {
      ...spare,
      name: 'hold-01',
      state: 'online',
      display_state: 'paused',
      can_scan: false,
      paused_at: '2026-10-31T11:00:00Z',
      paused_until: '2026-11-01T11:00:00Z',
    } as Sensor
    const summary: ListSummary = {
      kind: 'zone_down',
      zones: ['Edge'],
      sensor: held,
      offline: 0,
      attention: 0,
    }
    const view = show(summary)
    expect(screen.getByRole('alert').textContent).toMatch(
      /No sensor left can scan Edge\. hold-01 is paused until .*2026.*\./
    )
    expect(screen.queryByRole('button', { name: 'Fix hold-01' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Resume hold-01' }))
    expect(view.handlers.onResume).toHaveBeenCalledWith(held)
    view.unmount()

    // Without an end, and for someone who may not change sensors.
    show({ ...summary, sensor: { ...held, paused_until: undefined } }, 2, false)
    expect(screen.getByRole('alert')).toHaveTextContent('hold-01 is paused.')
    expect(screen.queryByRole('button', { name: 'Resume hold-01' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Open hold-01' })).toBeInTheDocument()
  })

  it('lets the button with a long sensor name wrap instead of being cut', () => {
    const name = 'Payments platform external perimeter: every production hostname'
    show({
      kind: 'zone_down',
      zones: ['Recovery'],
      sensor: { ...spare, name },
      offline: 1,
      attention: 0,
    })
    const button = screen.getByRole('button', { name: `Fix ${name}` })
    expect(button).toHaveClass('whitespace-normal', 'h-auto')
    expect(button.parentElement).toHaveClass('min-w-0')
  })

  it('says nothing without a sensor', () => {
    const { container } = show({ kind: 'none' })
    expect(container).toBeEmptyDOMElement()
  })
})
