import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { SensorVersionCell, type SensorVersionFields } from '../sensor-cells'
import { sdkVersionOptions } from '../sensor-facet-panel'
import type { ReleaseChannel } from '../../lib/fleet'

const CHANNEL: ReleaseChannel = {
  products: [
    { id: 'openctemio-sensor', latest_version: 'v0.5.0', min_version: 'v0.4.0', image: '' },
    {
      id: 'openctemio-connector-tenable',
      latest_version: 'v0.2.0',
      min_version: 'v0.1.0',
      image: '',
    },
  ],
  sdkLatest: 'v0.9.0',
}

function cell(sensor: SensorVersionFields, channel: ReleaseChannel = CHANNEL) {
  const { container } = render(<SensorVersionCell sensor={sensor} channel={channel} />)
  return container
}

describe('SensorVersionCell', () => {
  it('shows the version over the SDK, with the build facts in the tooltip', () => {
    const c = cell({
      version: '0.5.0',
      sdk_name: 'openctem-sdk-go',
      sdk_version: 'v0.9.0',
      sdk_status: 'current',
      sensor_product: 'openctemio-sensor',
      sensor_commit: 'abc1234',
      sensor_build_time: '2026-09-30T10:00:00Z',
    })
    // Two lines: the sensor release on top, the SDK under it.
    expect(c.querySelector('[data-slot="sensor-version"]')?.textContent).toBe('v0.5.0')
    expect(c.querySelector('[data-slot="sdk-version"]')?.textContent).toBe('SDK v0.9.0')
    expect(c.firstElementChild?.className).toContain('flex-col')
    const tip = c.querySelector('[title*="Product"]')
    expect(tip?.getAttribute('title')).toContain('Product: openctemio-sensor')
    expect(tip?.getAttribute('title')).toContain('Commit: abc1234')
    expect(tip?.getAttribute('title')).toContain('Built: ')
    expect(tip?.getAttribute('title')).toContain('SDK: openctem-sdk-go v0.9.0')
    // A current SDK carries no SDK tag.
    expect(screen.queryByText(/SDK (outdated|advisory)/)).toBeNull()
    expect(screen.getByText('Latest')).toBeInTheDocument()
  })

  it('leaves out the parts that are not reported', () => {
    expect(cell({ version: 'v0.4.2' }).textContent).toContain('v0.4.2')
    expect(cell({ version: 'v0.4.2' }).textContent).not.toContain('SDK')
    expect(cell({ sdk_version: '0.9.0', sdk_status: 'current' }).textContent).toBe('SDK v0.9.0')
    const empty = cell({ version: '', sdk_version: '' })
    expect(empty.textContent).toBe('—')
    expect(empty.querySelector('[data-slot="empty-cell"]')).toHaveAttribute(
      'title',
      'The sensor has not reported its version'
    )
  })

  it('shows an outdated SDK as information and an SDK advisory as a warning', () => {
    cell({ version: 'v0.5.0', sdk_version: 'v0.8.0', sdk_status: 'outdated' })
    const outdated = screen.getByText('SDK outdated')
    // An outdated SDK is information, not urgency: a neutral tag.
    expect(outdated.closest('[data-slot="tag"]')).not.toBeNull()
    expect(outdated).toHaveAttribute('title', 'SDK v0.9.0 is available')

    cell({ version: 'v0.5.0', sdk_version: 'v0.6.0', sdk_status: 'advisory' })
    const advisory = screen.getByText('SDK advisory')
    expect(advisory.closest('[data-health="warn"]')).not.toBeNull()
    expect(advisory).toHaveAttribute('title', 'This SDK release has a published security advisory')
  })

  it("judges each sensor against its own product's release line", () => {
    // v0.1.5 is far below the scanning sensor's minimum (v0.4.0), but the
    // connector's own line is v0.1.0..v0.2.0: an update, not unsupported.
    cell({ version: 'v0.1.5', sensor_product: 'openctemio-connector-tenable' })
    const update = screen.getByText('Update available')
    expect(update).toHaveAttribute('title', 'v0.2.0 is available')
    expect(screen.queryByText('Unsupported')).toBeNull()
  })

  it('prefers the release line the API sent for the sensor', () => {
    cell({
      version: 'v0.1.0',
      product: 'openctemio-connector-tenable',
      product_known: true,
      product_latest_version: 'v0.3.0',
      product_min_version: 'v0.2.0',
    })
    expect(screen.getByText('Unsupported')).toHaveAttribute(
      'title',
      'Older than the minimum supported v0.2.0'
    )
  })

  it('gives a custom product no update or unsupported verdict', () => {
    const c = cell({ version: 'v0.0.1', product: 'acme-custom', product_known: false })
    expect(c.textContent).toBe('v0.0.1')
    const c2 = cell({ version: 'v0.0.1', sensor_product: 'acme-custom' })
    expect(c2.textContent).toBe('v0.0.1')
  })
})

describe('sdkVersionOptions', () => {
  it('lists the stats versions newest first, "unknown" last, and keeps a stale selection', () => {
    expect(
      sdkVersionOptions({ unknown: 1, 'v0.8.1': 2, 'v0.9.0': 3 }, ['v0.7.0']).map((o) => [
        o.value,
        o.count,
      ])
    ).toEqual([
      ['v0.9.0', 3],
      ['v0.8.1', 2],
      ['v0.7.0', null],
      ['unknown', 1],
    ])
    expect(sdkVersionOptions(undefined)).toEqual([])
  })

  it('shows one signal at most in the list row, the worst of the release and its SDK', () => {
    const row = (sensor: SensorVersionFields) =>
      render(<SensorVersionCell sensor={sensor} channel={CHANNEL} inline />).container
    // A release update and an outdated SDK: one "Update available", no SDK chip.
    let c = row({ version: 'v0.4.5', sdk_version: 'v0.8.0', sdk_status: 'outdated' })
    expect(c.querySelectorAll('[data-slot="health-status"]')).toHaveLength(1)
    expect(c.querySelector('[data-state="update_available"]')).toHaveTextContent('Update available')
    expect(c.textContent).not.toContain('SDK outdated')
    const tip = c.querySelector('[data-slot="sensor-version-cell"]')?.getAttribute('title')
    expect(tip).toContain('v0.5.0 is available')
    expect(tip).toContain('SDK v0.9.0 is available')
    // The chip may wrap under the version, never be cut beside it.
    expect(c.querySelector('[data-slot="sensor-version-cell"]')).toHaveClass('flex-wrap')

    // An SDK advisory outranks an update; an unsupported part outranks both.
    c = row({ version: 'v0.4.5', sdk_version: 'v0.6.0', sdk_status: 'advisory' })
    expect(c.querySelector('[data-state="security_update"]')).toHaveTextContent('Security update')
    c = row({ version: 'v0.5.0', sdk_version: 'v0.1.0', sdk_status: 'unsupported' })
    expect(c.querySelectorAll('[data-slot="health-status"]')).toHaveLength(1)
    expect(c.querySelector('[data-state="unsupported"]')).toHaveTextContent('Unsupported')
  })
})
