import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { FleetHealthStrip } from '../fleet-health-strip'
import type { FleetSummary } from '../../lib/fleet'

const summary: FleetSummary = {
  total: 8,
  enabled: 7,
  byState: {
    online: 3,
    degraded: 1,
    refused: 0,
    late: 1,
    stale: 1,
    offline: 1,
    idle: 0,
    never_connected: 0,
    disabled: 1,
    revoked: 0,
  },
  canTakeJobs: 4,
  needsAttention: 3,
  attentionKinds: ['backlog', 'key', 'version'],
  updates: 2,
  unsupported: 1,
  jobsRunning: 4,
  jobSlots: 23,
  zones: { total: 4, covered: 3, uncovered: ['branch-hanoi'], late: [] },
  protocolV1: 0,
  hasProtocolInfo: false,
  cleanup: 0,
}

function renderStrip(over: Partial<React.ComponentProps<typeof FleetHealthStrip>> = {}) {
  const props = {
    summary,
    channel: {
      products: [
        { id: 'openctemio-sensor', latest_version: 'v0.4.2', min_version: 'v0.4.0', image: '' },
      ],
    },
    notConnectedActive: false,
    onToggleNotConnected: vi.fn(),
    attentionActive: false,
    onToggleAttention: vi.fn(),
    updatesActive: false,
    onToggleUpdates: vi.fn(),
    zoneGroupingActive: false,
    onToggleZoneGrouping: vi.fn(),
    protocolV1Active: false,
    onToggleProtocolV1: vi.fn(),
    ...over,
  }
  render(<FleetHealthStrip {...props} />)
  return props
}

describe('FleetHealthStrip', () => {
  it('shows how many sensors can take jobs, with the state mix', () => {
    renderStrip()
    expect(screen.getByText('Fleet health')).toBeInTheDocument()
    expect(screen.getByText('of 7 can take jobs')).toBeInTheDocument()
    expect(
      screen.getByRole('img', {
        name: '3 online, 3 degraded, late or stale, 1 offline, 1 disabled',
      })
    ).toBeInTheDocument()
  })

  it('holds the state bar and its legend line while loading, so nothing below moves', () => {
    renderStrip({ loading: true })
    const skeleton = document.querySelector('[data-slot="fleet-bar-skeleton"]')
    expect(skeleton).not.toBeNull()
    // Same boxes as the loaded bar: a 6px bar under a 4px gap, a 16px legend line.
    const [bar, legend] = Array.from(skeleton!.children)
    expect(bar).toHaveClass('mt-1', 'h-1.5')
    expect(legend).toHaveClass('mt-1.5', 'h-4')
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
  })

  it('shows every detail line whole: it wraps, never ends in an ellipsis, and is its tooltip', () => {
    renderStrip()
    const lines = document.querySelectorAll('[data-slot="fleet-detail-line"]')
    expect(lines.length).toBeGreaterThanOrEqual(2)
    for (const line of Array.from(lines)) {
      expect(line).toHaveClass('block', 'break-words')
      expect(line.className).not.toMatch(/truncate|line-clamp|text-ellipsis/)
      expect(line).toHaveAttribute('title', line.textContent)
    }
    const legend = document.querySelector('[data-slot="fleet-bar-legend"]')
    // One 16px line from 768 px; an item that does not fit goes to a hidden second line, never cut.
    expect(legend).toHaveClass('flex-wrap', 'md:h-4', 'md:overflow-hidden')
    expect(legend).toHaveAttribute(
      'title',
      '3 online, 3 degraded, late or stale, 1 offline, 1 disabled'
    )
  })

  it('fleet health filters to the sensors that are not connected', () => {
    const p = renderStrip({ notConnectedActive: true })
    const btn = screen.getByRole('button', { name: /Fleet health/ })
    expect(btn).toHaveAttribute('aria-pressed', 'true')
    fireEvent.click(btn)
    expect(p.onToggleNotConnected).toHaveBeenCalledTimes(1)
  })

  it('fleet health is a plain number when every sensor is connected', () => {
    renderStrip({
      summary: {
        ...summary,
        byState: { ...summary.byState, stale: 0, offline: 0, never_connected: 0 },
      },
    })
    expect(screen.queryByRole('button', { name: /Fleet health/ })).not.toBeInTheDocument()
  })

  it('names not connected and setup check among the attention kinds', () => {
    renderStrip({ summary: { ...summary, attentionKinds: ['offline', 'preflight'] } })
    expect(screen.getByText('not connected, setup check')).toBeInTheDocument()
  })

  it('needs attention filters the table and says what kind of problems', () => {
    const p = renderStrip()
    expect(screen.getByText('backlog, key, version')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Needs attention/ }))
    expect(p.onToggleAttention).toHaveBeenCalledTimes(1)
  })

  it('updates show the scanning sensor release and the ones below their product minimum', () => {
    const p = renderStrip({ updatesActive: true })
    expect(screen.getByText('scanning sensor v0.4.2')).toBeInTheDocument()
    expect(screen.getByText("1 below their product's minimum")).toBeInTheDocument()
    const btn = screen.getByRole('button', { name: /Update available/ })
    expect(btn).toHaveAttribute('aria-pressed', 'true')
    fireEvent.click(btn)
    expect(p.onToggleUpdates).toHaveBeenCalled()
  })

  it('zone coverage names the zone that has no online sensor and groups by zone', () => {
    const p = renderStrip()
    expect(screen.getByText('branch-hanoi has no online sensor')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Zone coverage/ }))
    expect(p.onToggleZoneGrouping).toHaveBeenCalled()
  })

  it('does not say every zone has an online sensor while a zone has only a late one', () => {
    renderStrip({
      summary: { ...summary, zones: { total: 4, covered: 4, uncovered: [], late: ['dmz'] } },
    })
    expect(screen.queryByText('every zone has an online sensor')).toBeNull()
    expect(screen.getByText('dmz has only a late sensor')).toBeInTheDocument()
  })

  it('shows "Still on protocol v1" only while some sensor is, and it filters', () => {
    expect(renderStrip().onToggleProtocolV1).toBeDefined()
    expect(screen.queryByText('Still on protocol v1')).toBeNull()
  })

  it('counts sensors still on protocol v1 with the upgrade deadline', () => {
    const p = renderStrip({ summary: { ...summary, protocolV1: 2, hasProtocolInfo: true } })
    expect(screen.getByText('upgrade to v0.5.0 before 2027-04-01')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Still on protocol v1/ }))
    expect(p.onToggleProtocolV1).toHaveBeenCalled()
  })

  it('has no zone metric without zones, and no inert jobs tile', () => {
    renderStrip({ summary: { ...summary, zones: null } })
    expect(screen.queryByText('Zone coverage')).toBeNull()
    expect(screen.queryByText('/ 23 slots')).toBeNull()
  })

  it('never shows more than five tiles, each one a filter', () => {
    renderStrip({ summary: { ...summary, protocolV1: 2, hasProtocolInfo: true } })
    expect(screen.getAllByRole('button').length).toBeLessThanOrEqual(5)
  })
})
