import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const perms = vi.hoisted(() => ({ granted: new Set<string>(['sensors:read']) }))
const api = vi.hoisted(() => ({
  toastError: vi.fn(),
  readiness: { data: undefined as unknown, error: undefined as unknown, isLoading: false },
  mutate: vi.fn(),
  bulk: vi.fn(),
  report: vi.fn(),
  update: vi.fn(),
  calls: [] as (string | null)[],
}))

vi.mock('sonner', () => ({ toast: { error: api.toastError, success: vi.fn() } }))
vi.mock('@/lib/permissions', () => ({
  Permission: { SensorsRead: 'sensors:read' },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
vi.mock('@/lib/api/sensor-readiness-hooks', () => ({
  useSensorReadiness: (id: string | null) => {
    api.calls.push(id)
    return { ...api.readiness, mutate: api.mutate }
  },
}))
vi.mock('@/features/scope/api/use-scope-api', () => ({
  createScopeTargetsBulk: api.bulk,
  invalidateScopeCache: vi.fn(async () => undefined),
}))
vi.mock('@/features/scope/components/add-to-scope-action', () => ({ reportBulkResult: api.report }))
vi.mock('@/lib/api/sensor-grant-hooks', () => ({
  useSensorGrant: () => ({ data: { trust_level: 'new', version: 1 }, mutate: vi.fn() }),
  grantUpdateRequest: (g: object, over: object) => ({ ...g, ...over }),
  updateSensorGrant: api.update,
}))

import en from '@/lib/i18n/dictionaries/en/sensors.json'
import vi_ from '@/lib/i18n/dictionaries/vi/sensors.json'

import { SensorReadinessChecklist, ZoneSensorsReadiness } from '../sensor-readiness'

const readiness = (items: object[], ready = false) => ({
  data: { sensor_id: 's1', ready, items },
  error: undefined,
  isLoading: false,
})

describe('SensorReadinessChecklist', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.calls = []
    perms.granted = new Set(['sensors:read'])
  })

  it('lists the blockers in the API order with their fixes, and hides what does not apply', () => {
    api.readiness = readiness([
      { key: 'online', state: 'ok' },
      {
        key: 'trusted',
        state: 'blocked',
        fix: { action: 'promote', permission: 'sensors:grant:widen', allowed: false },
      },
      {
        key: 'private_targets',
        state: 'unknown',
        fix: {
          action: 'enable_private',
          allowed: true,
          host_line: 'SENSOR_ALLOW_PRIVATE_TARGETS=1',
        },
      },
      { key: 'kill_switch', state: 'not_applicable' },
      { key: 'networks', state: 'ok', count: 1 },
      { key: 'scope', state: 'waiting', count: 1 },
    ])
    render(<SensorReadinessChecklist sensorId="s1" />)
    const rows = screen.getAllByRole('listitem').map((li) => li.getAttribute('data-testid'))
    expect(rows).toEqual([
      'readiness-online',
      'readiness-trusted',
      'readiness-private_targets',
      'readiness-networks',
      'readiness-scope',
    ])
    // Not allowed: who may fix it, no button.
    expect(screen.getByText(/sensors:grant:widen permission can fix this/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Allow active scanning' })).toBeNull()
    // A host step: the line to copy.
    expect(screen.getByText('SENSOR_ALLOW_PRIVATE_TARGETS=1')).toBeInTheDocument()
    expect(screen.getByText('1 of its networks wait for a scope approval.')).toBeInTheDocument()
    expect(screen.queryByText('Nothing blocks it')).toBeNull()
  })

  it('before the first report: one line, and only what this person can do now', () => {
    const items = (allowed: boolean) => [
      { key: 'online', state: 'waiting', fix: { action: 'show_install', allowed: true } },
      { key: 'trusted', state: 'blocked', fix: { action: 'promote', allowed } },
      { key: 'private_targets', state: 'waiting' },
      { key: 'kill_switch', state: 'waiting' },
      { key: 'networks', state: 'blocked', fix: { action: 'add_zone', allowed: true } },
      { key: 'sandbox', state: 'unknown' },
    ]
    const rows = () => screen.getAllByRole('listitem').map((li) => li.getAttribute('data-testid'))
    api.readiness = readiness(items(true))
    const { rerender } = render(<SensorReadinessChecklist sensorId="s1" justApproved />)
    expect(screen.getByRole('status')).toHaveTextContent(/^Waiting for the sensor to connect$/)
    expect(rows()).toEqual(['readiness-trusted', 'readiness-networks'])
    // A sensor that never came: the sheet also says what to check.
    rerender(<SensorReadinessChecklist sensorId="s1" />)
    expect(screen.getByRole('status')).toHaveTextContent(/run the install command on the host/i)
    api.readiness = readiness(items(false))
    rerender(<SensorReadinessChecklist sensorId="s1" justApproved />)
    expect(rows()).toEqual(['readiness-networks'])
  })

  it('adds the missing networks to scope through the scope service', async () => {
    api.readiness = readiness([
      {
        key: 'scope',
        state: 'blocked',
        count: 2,
        fix: {
          action: 'add_scope',
          permission: 'attack_surface:scope:write',
          allowed: true,
          patterns: ['10.0.0.0/16', '192.168.1.7/32'],
        },
      },
    ])
    api.bulk.mockResolvedValue({ created: 2 })
    const user = userEvent.setup()
    render(<SensorReadinessChecklist sensorId="s1" />)
    await user.click(screen.getByRole('button', { name: 'Add to scope' }))
    await waitFor(() => expect(api.bulk).toHaveBeenCalledTimes(1))
    expect(api.bulk.mock.calls[0][0].items).toEqual([
      { target_type: 'cidr', pattern: '10.0.0.0/16' },
      { target_type: 'ip_address', pattern: '192.168.1.7' },
    ])
    await waitFor(() => expect(api.mutate).toHaveBeenCalled())
  })

  it('promotes after the same confirmation as the Grant section', async () => {
    api.readiness = readiness([
      {
        key: 'trusted',
        state: 'blocked',
        fix: { action: 'promote', permission: 'sensors:grant:widen', allowed: true },
      },
    ])
    api.update.mockResolvedValue({ trust_level: 'trusted' })
    const user = userEvent.setup()
    render(<SensorReadinessChecklist sensorId="s1" />)
    await user.click(screen.getByRole('button', { name: 'Allow active scanning' }))
    expect(api.update).not.toHaveBeenCalled()
    await user.click(await screen.findByRole('button', { name: 'Promote' }))
    await waitFor(() =>
      expect(api.update).toHaveBeenCalledWith(
        's1',
        expect.objectContaining({ trust_level: 'trusted' })
      )
    )
  })

  it('answers a refused step-up the way the Grant section does, and keeps the sensor New', async () => {
    api.readiness = readiness([
      {
        key: 'trusted',
        state: 'blocked',
        fix: { action: 'promote', permission: 'sensors:grant:widen', allowed: true },
      },
    ])
    // The API client already opened its re-authentication dialog and the
    // person cancelled it: the original STEP_UP_REQUIRED error reaches us.
    api.update.mockRejectedValue(
      Object.assign(new Error('step-up'), { statusCode: 403, code: 'STEP_UP_REQUIRED' })
    )
    const user = userEvent.setup()
    render(<SensorReadinessChecklist sensorId="s1" />)
    await user.click(screen.getByRole('button', { name: 'Allow active scanning' }))
    await user.click(await screen.findByRole('button', { name: 'Promote' }))
    await waitFor(() =>
      expect(api.toastError).toHaveBeenCalledWith(
        'Confirm your identity to continue, then try again.'
      )
    )
    expect(api.mutate).not.toHaveBeenCalled()
  })

  it.each([
    ['ok', 'Networks assigned', 'Host allows private networks'],
    ['blocked', 'Assign networks', 'Allow private networks on the host'],
    ['unknown', 'Networks', 'Private networks'],
    ['waiting', 'Networks', 'Private networks'],
  ])('states a finished fact as a title only when it is true (%s)', (state, networks, priv) => {
    api.readiness = readiness([
      { key: 'online', state: 'ok' },
      { key: 'networks', state },
      { key: 'private_targets', state },
    ])
    render(<SensorReadinessChecklist sensorId="s1" />)
    const title = (key: string) =>
      screen.getByTestId(`readiness-${key}`).querySelector('p')?.textContent
    expect(title('networks')).toBe(networks)
    expect(title('private_targets')).toBe(priv)
  })

  it.each([
    ['en', en],
    ['vi', vi_],
  ])('names every item in three ways, none the same as the finished fact (%s)', (_l, dict) => {
    const d = dict as Record<string, string>
    const facts = Object.keys(d).filter((k) => /^sensors\.readiness\.item\.\w+\.title$/.test(k))
    expect(facts).toHaveLength(7)
    for (const k of facts) {
      const item = k.replace(/title$/, '')
      for (const other of ['todo', 'subject']) {
        expect(d[item + other], item + other).toBeTruthy()
        expect(d[item + other], item + other).not.toBe(d[k])
      }
    }
  })

  const internalOnly = [
    { key: 'online', state: 'ok' },
    {
      key: 'private_targets',
      state: 'blocked',
      optional: true,
      fix: { action: 'enable_private', allowed: true, host_line: 'sudo touch /x' },
    },
    {
      key: 'networks',
      state: 'blocked',
      optional: true,
      fix: { action: 'add_zone', allowed: true },
    },
    { key: 'scope', state: 'ok' },
  ]
  const rowsShown = () =>
    screen.getAllByRole('listitem').map((li) => li.getAttribute('data-testid'))

  it('shows an optional internal step quietly, last, with its fix', () => {
    api.readiness = readiness(internalOnly)
    render(<SensorReadinessChecklist sensorId="s1" />)
    expect(rowsShown()).toEqual([
      'readiness-online',
      'readiness-scope',
      'readiness-private_targets',
      'readiness-networks',
    ])
    for (const key of ['private_targets', 'networks']) {
      const row = screen.getByTestId(`readiness-${key}`)
      expect(row.querySelector('.text-warning')).toBeNull()
      expect(row).toHaveTextContent('Only needed to scan internal networks')
      expect(row).not.toHaveTextContent('Not done yet')
    }
    expect(screen.getByText('sudo touch /x')).toBeInTheDocument()
    expect(screen.getByRole('link')).toHaveAttribute('href', expect.stringContaining('tab=zones'))
  })

  it('keeps an optional step a blocker where a scan needs it, and without the mark', () => {
    api.readiness = readiness(internalOnly)
    const { unmount } = render(<SensorReadinessChecklist sensorId="s1" blockersOnly />)
    expect(rowsShown()).toEqual(['readiness-private_targets', 'readiness-networks'])
    const blocked = screen.getByTestId('readiness-networks')
    expect(blocked.querySelector('.text-warning')).not.toBeNull()
    expect(blocked).not.toHaveTextContent('Only needed')
    unmount()
    // An API without the mark reads as before.
    api.readiness = readiness([{ key: 'networks', state: 'blocked' }])
    render(<SensorReadinessChecklist sensorId="s1" />)
    const row = screen.getByTestId('readiness-networks')
    expect(row.querySelector('.text-warning')).not.toBeNull()
    expect(row).toHaveTextContent('Not done yet')
  })

  it('says when nothing blocks it', () => {
    api.readiness = readiness([{ key: 'online', state: 'ok' }], true)
    render(<SensorReadinessChecklist sensorId="s1" />)
    expect(screen.getByText('Nothing blocks it')).toBeInTheDocument()
  })
})

describe('ZoneSensorsReadiness', () => {
  beforeEach(() => {
    api.calls = []
    perms.granted = new Set(['sensors:read'])
    api.readiness = readiness([
      { key: 'online', state: 'ok' },
      { key: 'trusted', state: 'blocked' },
    ])
  })

  it('shows the blockers of the zone sensors, at most three', () => {
    render(<ZoneSensorsReadiness sensorIds={['a', 'b', 'c', 'd']} />)
    expect(new Set(api.calls)).toEqual(new Set(['a', 'b', 'c']))
    expect(screen.queryAllByTestId('readiness-online')).toHaveLength(0)
    expect(screen.getAllByTestId('readiness-trusted')).toHaveLength(3)
  })

  it('warns about a zone without a sensor, and shows nothing without sensors:read', () => {
    const { unmount } = render(<ZoneSensorsReadiness sensorIds={[]} />)
    expect(screen.getByTestId('zone-no-sensor')).toBeInTheDocument()
    unmount()
    perms.granted = new Set()
    const { container } = render(<ZoneSensorsReadiness sensorIds={['a']} />)
    expect(container).toBeEmptyDOMElement()
  })
})
