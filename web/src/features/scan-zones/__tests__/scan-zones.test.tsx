import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'
import type { ScanZone } from '@/lib/api/scan-zone-types'
import type { RunDispatch } from '@/lib/api/scan-types'
import type { Sensor } from '@/lib/api/sensor-types'

// Radix Switch measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
const api = vi.hoisted(() => ({
  createScanZone: vi.fn(),
  updateScanZone: vi.fn(),
  invalidateScanZonesCache: vi.fn(async () => undefined),
}))

vi.mock('@/lib/permissions', () => ({
  Can: ({ permission, children }: { permission: string; children: React.ReactNode }) =>
    perms.granted.has(permission) ? children : null,
  Permission: {
    ScanZonesRead: 'sensors:zones:read',
    ScanZonesWrite: 'sensors:zones:write',
    ScanZonesDelete: 'sensors:zones:delete',
    SensorsRead: 'sensors:read',
  },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/api/scan-zone-hooks', () => ({
  ...api,
  useScanZones: () => ({ data: { data: [], total: 0 } }),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  useSensors: () => ({ data: { items: [] }, isLoading: false }),
  useAllSensors: () => ({ data: { items: [] }, isLoading: false }),
}))

import { ScanZoneTable } from '../components/scan-zone-table'
import { ScanZoneDialog } from '../components/scan-zone-dialog'
import { RunDispatchPanel } from '../components/run-dispatch-panel'
import { addressesOutsideZones } from '../components/zone-coverage-card'
import { describeScanZoneError, scanZoneErrorCode, triggerErrorHint } from '../lib/errors'

const zone: ScanZone = {
  id: 'z1',
  tenant_id: 't1',
  name: 'HQ',
  description: 'Head office',
  is_default: false,
  ranges: ['10.1.0.0/16', '10.2.0.0/16', '10.3.0.0/16', '10.4.0.0/16'],
  sensor_ids: ['s1'],
  created_at: '',
  updated_at: '',
}
const sensor = {
  id: 's1',
  tenant_id: 't1',
  name: 'hq-scanner',
  status: 'active',
  health: 'online',
} as Sensor

function renderTable(assigned: Sensor = sensor) {
  return render(
    <ScanZoneTable
      zones={[zone]}
      coverageByZone={new Map()}
      sensorsById={new Map([['s1', assigned]])}
      onEdit={vi.fn()}
      onSensors={vi.fn()}
      onDelete={vi.fn()}
    />
  )
}

describe('ScanZoneTable', () => {
  beforeEach(() => perms.granted.clear())

  it('shows ranges truncated with +N and the assigned sensor', () => {
    renderTable()
    expect(screen.getByText('10.1.0.0/16')).toBeInTheDocument()
    expect(screen.getByText('+2')).toBeInTheDocument()
    expect(screen.getByText('hq-scanner')).toBeInTheDocument()
  })

  it.each([
    ['degraded', 'online', '1/1', 'Degraded'],
    ['late', 'late', '1/1', 'Late'],
    ['stale', 'error', '0/1', 'Refused'],
  ] as const)(
    'counts the sensors that can take work and names the state: %s, health %s',
    (state, health, count, word) => {
      renderTable({ ...sensor, state, health, work_refused: word === 'Refused' } as Sensor)
      expect(screen.getByText(count).parentElement).toHaveTextContent(
        `${count} sensors can take work`
      )
      expect(screen.getByTitle(`hq-scanner: ${word}`)).toHaveTextContent(`(${word})`)
    }
  )

  it('gives a read-only user no row actions', () => {
    perms.granted.add('sensors:zones:read')
    renderTable()
    expect(screen.queryByRole('button', { name: /actions for hq/i })).not.toBeInTheDocument()
  })

  it('offers edit, assign and delete to a zone admin', async () => {
    perms.granted = new Set(['sensors:zones:read', 'sensors:zones:write', 'sensors:zones:delete'])
    renderTable()
    await userEvent.click(screen.getByRole('button', { name: /actions for hq/i }))
    // The menu's code loads after the page: its items appear a moment later.
    expect(await screen.findByRole('menuitem', { name: /edit/i })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: /assign sensors/i })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: /delete/i })).toBeInTheDocument()
  })
})

describe('ScanZoneDialog', () => {
  beforeEach(() => vi.clearAllMocks())

  it('blocks a deny-listed range before calling the API', async () => {
    render(<ScanZoneDialog open onOpenChange={vi.fn()} />)
    await userEvent.type(screen.getByLabelText('Name'), 'Lab')
    await userEvent.type(screen.getByLabelText('Ranges'), '0.0.0.0/0')
    expect(screen.getByTestId('zone-range-errors')).toHaveTextContent(/deny list/)
    await userEvent.click(screen.getByRole('button', { name: /create zone/i }))
    expect(api.createScanZone).not.toHaveBeenCalled()
  })

  it('surfaces the server message and hint on a duplicate name (409)', async () => {
    api.createScanZone.mockRejectedValueOnce(
      new ApiClientError('scan zone name "Lab" is already used', 'ZONE_NAME_TAKEN', 409)
    )
    render(<ScanZoneDialog open onOpenChange={vi.fn()} />)
    await userEvent.type(screen.getByLabelText('Name'), 'Lab')
    await userEvent.type(screen.getByLabelText('Ranges'), '10.9.0.0/16')
    await userEvent.click(screen.getByRole('button', { name: /create zone/i }))
    const alert = await screen.findByTestId('zone-server-error')
    expect(alert).toHaveTextContent('already used')
    expect(alert).toHaveTextContent(/unique per team/)
    expect(api.createScanZone).toHaveBeenCalledWith({
      name: 'Lab',
      description: '',
      is_default: false,
      ranges: ['10.9.0.0/16'],
    })
  })
})

describe('RunDispatchPanel', () => {
  it('opens a waiting run whose zone has no sensor (sensor_ids null on older runs)', () => {
    perms.granted.clear()
    const dispatch: RunDispatch = {
      resolved_targets: 1,
      excluded_targets: 0,
      zone_routing: {
        jobs: 1,
        unzoned_targets: 0,
        uncovered_targets: 0,
        zones: [
          {
            zone_id: 'z',
            zone_name: 'default',
            targets: 1,
            jobs: 1,
            queued_jobs: 1,
            sensor_ids: null,
          },
        ],
      },
    }
    render(<RunDispatchPanel dispatch={dispatch} />)
    const table = screen.getByTestId('zone-share-table')
    expect(within(table).getByText('default')).toBeInTheDocument()
    expect(within(table).getByText('No online sensor yet')).toBeInTheDocument()
  })

  it('groups skipped targets by reason, neutral when expected, and keeps other warnings', async () => {
    perms.granted.clear()
    const dispatch: RunDispatch = {
      resolved_targets: 555,
      excluded_targets: 0,
      warnings: ['gone-name not scanned: does not resolve in DNS', 'other note'],
      uncovered_targets: [{ target: 'gone-name', reason: 'does not resolve in DNS' }],
      zone_routing: { jobs: 13, unzoned_targets: 121, uncovered_targets: 434, zones: [] },
      sensor_routing: 'tenant',
      will_scan: 121,
      skipped: [
        { reason: 'unresolved', tone: 'info', count: 434, targets: ['gone-name'] },
        { reason: 'zone_no_sensor', tone: 'warning', count: 1, targets: ['10.3.0.1'] },
      ],
    }
    render(<RunDispatchPanel dispatch={dispatch} />)
    expect(screen.getByTestId('outcome-will-scan')).toHaveTextContent('121')
    expect(screen.getByTestId('outcome-skipped')).toHaveTextContent('435')
    // Nothing on the card is red: skipping is an outcome, not a failure.
    expect(screen.getByTestId('run-dispatch').querySelector('.text-destructive')).toBeNull()
    const unresolved = screen.getByText('Do not resolve in DNS').closest('li')!
    expect(unresolved).toHaveAttribute('data-tone', 'info')
    await userEvent.click(within(unresolved).getByRole('button'))
    expect(within(unresolved).getByText('gone-name')).toBeInTheDocument()
    expect(within(unresolved).getByText(/and 433 more not listed/)).toBeInTheDocument()
    const warnings = screen.getByTestId('run-warnings')
    expect(
      within(warnings).queryByText((text) => text.includes('gone-name'))
    ).not.toBeInTheDocument()
    expect(within(warnings).getByText('other note')).toBeInTheDocument()
    // No zone took a share: no zone table and no zone wording.
    expect(screen.queryByTestId('zone-share-table')).not.toBeInTheDocument()
    expect(screen.queryByText(/public targets go to any of your sensors/)).not.toBeInTheDocument()
  })

  it('groups an older run from its listed uncovered targets and shows the zone share', () => {
    perms.granted.clear()
    render(
      <RunDispatchPanel
        dispatch={{
          resolved_targets: 3,
          excluded_targets: 0,
          uncovered_targets: [
            { target: '10.9.9.9', reason: 'private address outside every scan zone' },
          ],
          zone_routing: {
            jobs: 2,
            unzoned_targets: 0,
            uncovered_targets: 1,
            zones: [
              {
                zone_id: 'z1',
                zone_name: 'HQ',
                targets: 2,
                jobs: 2,
                queued_jobs: 0,
                sensor_ids: [],
              },
            ],
          },
        }}
      />
    )
    expect(screen.getByTestId('outcome-will-scan')).toHaveTextContent('2')
    expect(screen.getByText('Other reasons').closest('li')).toHaveAttribute('data-tone', 'warning')
    expect(within(screen.getByTestId('zone-share-table')).getByText('HQ')).toBeInTheDocument()
  })

  it('shows what each dynamic target resolved to when the run started (RFC-068)', () => {
    perms.granted.clear()
    render(
      <RunDispatchPanel
        dispatch={{
          resolved_targets: 5001,
          excluded_targets: 0,
          target_expansion: [
            {
              selector: '*.example.com',
              kind: 'wildcard',
              matched: 5000,
              capped: true,
              sample: ['a.example.com', 'b.example.com'],
            },
            { selector: '203.0.113.0/24', kind: 'cidr', matched: 1 },
          ],
        }}
      />
    )
    const list = screen.getByTestId('run-target-expansion')
    expect(within(list).getByText('*.example.com')).toBeInTheDocument()
    expect(within(list).getByText(/5,000 known names/)).toBeInTheDocument()
    expect(within(list).getByText('Capped')).toBeInTheDocument()
    expect(within(list).getByText('a.example.com, b.example.com')).toBeInTheDocument()
    expect(within(list).getByText(/1 known host$/)).toBeInTheDocument()
  })
})

describe('helpers', () => {
  it('lists inventory addresses outside every zone, private first', () => {
    const out = addressesOutsideZones(
      [
        { id: 'a', name: '10.1.2.3', type: 'ip_address' },
        { id: 'b', name: '203.0.113.5', type: 'ip_address' },
        { id: 'c', name: '192.168.7.7', type: 'host' },
        { id: 'd', name: 'web.example.com', type: 'host' },
      ],
      [zone]
    )
    expect(out.map((o) => [o.address, o.private])).toEqual([
      ['192.168.7.7', true],
      ['203.0.113.5', false],
    ])
  })

  it('explains trigger refusals', () => {
    const err = new ApiClientError('No target...', 'NO_ZONE_COVERAGE', 400)
    expect(triggerErrorHint(err)).toMatch(/private ranges to a scan zone/)
    expect(describeScanZoneError(err, 'x').status).toBe(400)
    expect(triggerErrorHint(new Error('x'))).toBeUndefined()
    // research/25: refusals from the sensor policy pre-check and the opt-ins.
    expect(
      triggerErrorHint(new ApiClientError('No sensor...', 'SENSOR_POLICY_REFUSED', 400))
    ).toMatch(/local policy/)
    expect(triggerErrorHint(new ApiClientError('Off', 'SENSOR_OPT_IN_DISABLED', 400))).toMatch(
      /owner can turn it on/
    )
  })

  it('tells zone conflicts apart when the server sends the generic CONFLICT code', () => {
    const conflict = (m: string) => new ApiClientError(m, 'CONFLICT', 409)
    expect(scanZoneErrorCode(conflict('a scan zone with this name already exists'))).toBe(
      'ZONE_NAME_TAKEN'
    )
    expect(scanZoneErrorCode(conflict('the tenant already has a default scan zone'))).toBe(
      'DEFAULT_ZONE_EXISTS'
    )
    expect(
      scanZoneErrorCode(conflict('2 scan(s) are pinned to this scan zone; switch them first'))
    ).toBe('ZONE_IN_USE')
    expect(scanZoneErrorCode(new ApiClientError('x', 'ZONE_IN_USE', 409))).toBe('ZONE_IN_USE')
  })
})
