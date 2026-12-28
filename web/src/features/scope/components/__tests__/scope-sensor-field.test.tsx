// The sensor of a private range, in the scope dialog and on an entry
// (server/docs/specs/private-range-sensor.md).
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import type { ApiScopeTarget } from '../../api/scope-api.types'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  ...api,
}))
const perms = vi.hoisted(() => ({ zones: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    useHasPermission: (p: string) => p !== actual.Permission.ScanZonesWrite || perms.zones,
    usePermissions: () => ({ can: () => true, isOwner: () => false }),
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))
const fleet = vi.hoisted(() => ({ items: [] as unknown[] }))
vi.mock('@/lib/api/sensor-hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/sensor-hooks')>()),
  useAllSensors: (_c: unknown, enabled: boolean) => ({
    data: enabled ? { items: fleet.items } : undefined,
    isLoading: false,
  }),
}))

const zones = vi.hoisted(() => ({ refresh: vi.fn(async () => {}) }))
vi.mock('@/lib/api/scan-zone-hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/scan-zone-hooks')>()),
  invalidateScanZonesCache: zones.refresh,
}))

const { ScopeEntryDialog } = await import('../scope-entry-dialog')
const { ScopeSensorHint } = await import('../scope-sensor-field')

const settings = {
  one_off_targets: 'admins_and_requests',
  one_off_max_days: 7,
  default_max_tier: 't1',
  effective_widening_approvals: 0,
  admin_count: 2,
  active_proof: 'off',
  approval_policy: { entries_need_approval: false, tier_ceilings: false },
}
const A = { id: 'a', name: 'Site A', type: 'worker', status: 'active' }
const B = { id: 'b', name: 'Site B', type: 'worker', status: 'active' }
const collector = { id: 'c', name: 'Collector', type: 'collector', status: 'active' }
const revoked = { id: 'r', name: 'Old', type: 'worker', status: 'revoked' }

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

// jsdom has no layout: the select scrolls its open list.
Element.prototype.scrollIntoView ??= () => {}

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

type Item = { target_type: string; pattern: string }
const created = () => api.post.mock.calls.filter(([u]) => u === '/api/v1/scope/targets')
const asked = () => api.post.mock.calls.filter(([u]) => u === '/api/v1/scope/targets/reach')

beforeEach(() => {
  perms.zones = true
  fleet.items = [A]
  toast.success.mockReset()
  toast.warning.mockReset()
  zones.refresh.mockClear()
  api.get.mockReset().mockResolvedValue(settings)
  api.post.mockReset().mockImplementation((url: string, body: { items?: Item[] }) => {
    if (url.endsWith('/reach'))
      return Promise.resolve({
        sensor: body.items?.map((i) => (i.pattern.startsWith('10.') ? 'missing' : 'not_needed')),
      })
    if (url.endsWith('/targets'))
      return Promise.resolve({
        id: 'e1',
        pattern: '10.1.0.0/16',
        status: 'active',
        sensor: 'applied',
      })
    return Promise.resolve({})
  })
})

const type = async (value: string) =>
  fireEvent.change(await screen.findByLabelText('What'), { target: { value } })
const line = () => screen.findByTestId('scope-sensor', undefined, { timeout: 3000 })
const add = (user: ReturnType<typeof userEvent.setup>) =>
  user.click(screen.getByRole('button', { name: 'Add to scope' }))

describe('the sensor line of the scope dialog', () => {
  it('has the only sensor chosen and sends it', async () => {
    fleet.items = [A, collector, revoked]
    const user = userEvent.setup({ delay: null })
    wrap(<ScopeEntryDialog open onOpenChange={() => {}} />)
    await type('10.1.0.0/16')
    expect(await line()).toHaveTextContent('Which sensor reaches it?')
    expect(screen.getByRole('combobox', { name: 'Which sensor reaches it?' })).toHaveTextContent(
      'Site A'
    )
    await add(user)
    await waitFor(() => expect(created()).toHaveLength(1))
    expect(created()[0][1]).toMatchObject({ pattern: '10.1.0.0/16', sensor_id: 'a' })
    // The scan zones page shows the new zone.
    await waitFor(() => expect(zones.refresh).toHaveBeenCalled())
  })

  it('asks for a choice between several, and Choose later sends none', async () => {
    fleet.items = [B, A]
    const user = userEvent.setup({ delay: null })
    wrap(<ScopeEntryDialog open onOpenChange={() => {}} />)
    await type('10.1.0.0/16')
    await line()
    const select = screen.getByRole('combobox', { name: 'Which sensor reaches it?' })
    expect(select).toHaveTextContent('Choose a sensor')
    await add(user)
    expect(
      await screen.findByText('Choose the sensor that reaches it, or Choose later.')
    ).toBeInTheDocument()
    expect(created()).toHaveLength(0)
    fireEvent.keyDown(select, { key: 'Enter' })
    await user.click(await screen.findByRole('option', { name: 'Choose later' }))
    await add(user)
    await waitFor(() => expect(created()).toHaveLength(1))
    expect(created()[0][1].sensor_id).toBeUndefined()
    expect(zones.refresh).not.toHaveBeenCalled()
  })

  it('says to add a sensor when there is none, and still saves', async () => {
    fleet.items = []
    api.post.mockImplementation((url: string) =>
      Promise.resolve(
        url.endsWith('/reach')
          ? { sensor: ['missing'] }
          : { id: 'e1', pattern: '10.1.0.0/16', status: 'active', sensor: 'missing' }
      )
    )
    const user = userEvent.setup({ delay: null })
    wrap(<ScopeEntryDialog open onOpenChange={() => {}} />)
    await type('10.1.0.0/16')
    expect(await line()).toHaveTextContent('You have no sensor yet.')
    expect(screen.getByRole('link', { name: 'Add a sensor' })).toHaveAttribute('href', '/sensors')
    await add(user)
    await waitFor(() => expect(toast.warning).toHaveBeenCalledWith('No sensor reaches this range'))
  })

  it('is information without the right to manage zones, and names no sensor', async () => {
    perms.zones = false
    wrap(<ScopeEntryDialog open onOpenChange={() => {}} />)
    await type('10.1.0.0/16')
    expect(await line()).toHaveTextContent('An administrator still has to choose the sensor.')
    expect(screen.queryByText('Site A')).not.toBeInTheDocument()
  })

  it('is absent for a public range, and a name is not even asked about', async () => {
    wrap(<ScopeEntryDialog open onOpenChange={() => {}} />)
    await type('203.0.113.0/24')
    await waitFor(() => expect(asked()).toHaveLength(1), { timeout: 3000 })
    expect(screen.queryByTestId('scope-sensor')).not.toBeInTheDocument()
    await type('example.com')
    await new Promise((r) => setTimeout(r, 800))
    expect(asked()).toHaveLength(1)
  })

  it('is one line for a pasted list', async () => {
    wrap(<ScopeEntryDialog open onOpenChange={() => {}} />)
    await type('10.1.0.0/16\n10.2.0.0/16\nexample.com')
    await line()
    expect(screen.getAllByTestId('scope-sensor')).toHaveLength(1)
    expect(asked()[0][1].items).toHaveLength(2)
  })
})

describe('the hint on an entry', () => {
  const entry: ApiScopeTarget = {
    id: 'e1',
    pattern: '10.1.0.0/16',
    status: 'active',
    sensor: 'missing',
  }

  it('offers Choose sensor and saves the choice', async () => {
    api.post.mockResolvedValue({ ...entry, sensor: 'applied' })
    const user = userEvent.setup({ delay: null })
    wrap(<ScopeSensorHint entry={entry} />)
    expect(screen.getByText('No sensor reaches this range')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Choose sensor' }))
    await user.click(await screen.findByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/scope/targets/e1/sensor', { sensor_id: 'a' })
    )
    expect(toast.success).toHaveBeenCalledWith('Sensor saved')
  })

  it.each([
    ['applied', 'active', true],
    ['on_approval', 'pending', true],
    ['not_needed', 'active', true],
    ['not_needed', 'pending', true],
    ['not_needed', 'inactive', false],
    ['not_needed', 'rejected', false],
    ['not_needed', 'expired', false],
  ] as const)('answer %s on an entry that is %s: saved %s', async (sensor, status, saved) => {
    api.post.mockResolvedValue({ ...entry, status, sensor })
    const user = userEvent.setup({ delay: null })
    wrap(<ScopeSensorHint entry={entry} />)
    await user.click(screen.getByRole('button', { name: 'Choose sensor' }))
    await user.click(await screen.findByRole('button', { name: 'Save' }))
    if (saved) {
      await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Sensor saved'))
      return
    }
    await waitFor(() =>
      expect(toast.warning).toHaveBeenCalledWith(
        'This entry is not in effect any more, so no sensor was saved.'
      )
    )
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('has no button without the right', () => {
    perms.zones = false
    wrap(<ScopeSensorHint entry={entry} />)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('says what the approval adds, with or without the name', () => {
    const { rerender } = render(
      <ScopeSensorHint
        entry={{ ...entry, sensor: 'on_approval', sensor_choice: { id: 'a', name: 'Site A' } }}
      />
    )
    expect(screen.getByText('On approval, Site A scans this range.')).toBeInTheDocument()
    rerender(<ScopeSensorHint entry={{ ...entry, sensor: 'on_approval', sensor_choice: {} }} />)
    expect(
      screen.getByText('On approval, a sensor of your organization scans this range.')
    ).toBeInTheDocument()
  })

  it('shows nothing when a sensor reaches the range', () => {
    const { container } = render(<ScopeSensorHint entry={{ ...entry, sensor: 'not_needed' }} />)
    expect(container).toBeEmptyDOMElement()
  })
})
