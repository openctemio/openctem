import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { actOnSharedSensor, setSharedSensorPosition } from '../api/use-shared-fleet'
import { SharedFleetMobileCard, SharedFleetPanel } from '../components/shared-fleet-panels'

const state = vi.hoisted(() => ({
  role: 'readonly' as string,
  permissions: undefined as string[] | undefined,
  extra: 0,
  status: '',
  tools: ['nuclei', 'httpx'] as string[],
  health: 'online' as string,
  region: 'eu' as string,
  relay: undefined as unknown,
}))
const useFeedRelay = vi.hoisted(() => vi.fn())
// ?status= lives in the URL; a plain value stands in for the router.
vi.mock('@/hooks/use-url-param', () => ({
  useUrlFilter: () => [state.status, vi.fn()],
}))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => ({ role: state.role, permissions: state.permissions }),
  useAdminOrNull: () => ({ role: state.role }),
}))
vi.mock('../api/use-feed-relay', () => ({
  useFeedRelay: (enabled: boolean) => {
    useFeedRelay(enabled)
    return { data: enabled ? state.relay : undefined }
  },
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../api/use-shared-fleet', async (orig) => ({
  ...(await orig<typeof import('../api/use-shared-fleet')>()),
  actOnSharedSensor: vi.fn(),
  setSharedSensorPosition: vi.fn(async () => undefined),
  useSharedFleet: () => ({
    isLoading: false,
    mutate: vi.fn(),
    data: {
      sensors: [
        {
          id: 's1',
          name: 'shared-eu-1',
          region: state.region,
          status: 'active',
          health: state.health,
          version: 'v1.2.3',
          tools: state.tools,
          current_jobs: 1,
          max_jobs: 4,
          created_at: '2026-10-01T00:00:00Z',
        },
        ...Array.from({ length: state.extra }, (_, i) => ({
          id: `x${i}`,
          name: `shared-extra-${i + 1}`,
          status: 'active',
          health: 'offline',
          tools: [],
          current_jobs: 0,
          max_jobs: 0,
          created_at: '2026-10-01T00:00:00Z',
        })),
      ],
    },
  }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

beforeEach(() => {
  vi.clearAllMocks()
  state.role = 'readonly'
  state.extra = 0
  state.status = ''
  state.permissions = undefined
  state.tools = ['nuclei', 'httpx']
  state.health = 'online'
  state.region = 'eu'
  state.relay = undefined
})

describe('SharedFleetPanel', () => {
  it('is a named table, the sensor and its region on one line, no action for a read-only administrator', () => {
    render(<SharedFleetPanel />)
    const table = screen.getByRole('table', { name: 'Sensors' })
    const row = within(table).getAllByRole('row')[1]
    expect(within(row).getByText('shared-eu-1')).toBeInTheDocument()
    expect(within(row).getByText('eu')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Actions for the sensor/ })).toBeNull()
  })

  it('every sensor can be reached when there are more than one page of them', async () => {
    state.extra = 29
    const user = userEvent.setup()
    render(<SharedFleetPanel />)
    const table = screen.getByRole('table', { name: 'Sensors' })
    expect(within(table).queryByText('shared-extra-29')).toBeNull()
    await user.click(screen.getByRole('button', { name: /next page/i }))
    expect(within(table).getByText('shared-extra-29')).toBeInTheDocument()
  })

  it('?status=offline keeps only the sensors that are not online', () => {
    state.status = 'offline'
    state.extra = 2
    render(<SharedFleetPanel />)
    const table = screen.getByRole('table', { name: 'Sensors' })
    expect(within(table).queryByText('shared-eu-1')).toBeNull()
    expect(within(table).getByText('shared-extra-2')).toBeInTheDocument()
  })

  it('offers a super admin Pause and Retire in the row menu, each through its confirmation', async () => {
    state.role = 'super_admin'
    const user = userEvent.setup()
    render(<SharedFleetPanel />)
    await user.click(screen.getByRole('button', { name: 'Actions for the sensor shared-eu-1' }))
    expect(await screen.findByRole('menuitem', { name: /Pause/ })).toBeInTheDocument()
    await user.click(screen.getByRole('menuitem', { name: /Retire/ }))
    // The same typed confirmation as before: nothing is sent until it is filled.
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    expect(actOnSharedSensor).not.toHaveBeenCalled()
  })
})

describe('where a shared sensor stands', () => {
  it('shows Not known, chooses nothing for the administrator, and sends the answer with its proof', async () => {
    state.role = 'super_admin'
    const user = userEvent.setup()
    render(<SharedFleetPanel />)
    expect(
      within(screen.getByRole('table', { name: 'Sensors' })).getByText('Not known')
    ).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Actions for the sensor shared-eu-1' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Set where it stands' }))
    const dialog = await screen.findByRole('dialog')
    for (const r of within(dialog).getAllByRole('radio')) expect(r).not.toBeChecked()
    await user.clear(within(dialog).getByLabelText(/reason/i))
    await user.type(within(dialog).getByLabelText(/reason/i), 'host is in the public cloud')
    const code = within(dialog).queryByLabelText(/code/i)
    if (code) await user.type(code, '123456')
    const save = within(dialog).getByRole('button', { name: 'Save' })
    expect(save).toBeDisabled()
    await user.click(within(dialog).getByRole('radio', { name: 'On the internet' }))
    await user.click(save)
    expect(setSharedSensorPosition).toHaveBeenCalledWith(
      's1',
      'outside',
      expect.objectContaining({ reason: 'host is in the public cloud' })
    )
  })
})

describe('a feed relay sensor', () => {
  const relay = (over: Record<string, unknown> = {}) => ({
    mode: 'direct',
    sensor_ids: [],
    sensors: [],
    candidates: [{ id: 's1', name: 'shared-eu-1', status: 'active', eligible: true }],
    ...over,
  })
  const hint = () =>
    screen.queryByRole('link', {
      name: 'This sensor can bring the vulnerability data: choose Relay in Feed delivery.',
    })
  const panel = (over: Record<string, unknown> = {}) => {
    state.tools = []
    state.relay = relay(over)
    return render(<SharedFleetPanel />)
  }

  it('is labelled, and while delivery is Direct one line leads to Feed delivery', () => {
    panel()
    expect(screen.getByText('Feed relay')).toBeInTheDocument()
    expect(hint()).toHaveAttribute('href', '/system/vulnerability-data')
  })

  it('keeps the name in view: a region gives way first, and no filler for none', () => {
    panel()
    expect(screen.getByText('eu')).toHaveClass('shrink-[999]', 'truncate')
    state.region = ''
    panel()
    expect(screen.queryByText('No region')).toBeNull()
  })

  it('a designated one is labelled too, and Relay mode asks for nothing', () => {
    panel({ mode: 'relay', sensor_ids: ['s1'], candidates: [] })
    expect(screen.getByText('Feed relay')).toBeInTheDocument()
    expect(hint()).toBeNull()
  })

  it('asks for nothing when the mode is locked', () => {
    panel({ locked: 'bundle_dir' })
    expect(hint()).toBeNull()
  })

  it('asks for nothing while the sensor is offline', () => {
    state.health = 'offline'
    panel()
    expect(screen.getByText('Feed relay')).toBeInTheDocument()
    expect(hint()).toBeNull()
  })

  it('is not a sensor with tools, nor one that may not relay', () => {
    state.relay = relay()
    const view = render(<SharedFleetPanel />)
    expect(screen.queryByText('Feed relay')).toBeNull()
    expect(hint()).toBeNull()
    view.unmount()
    panel({ candidates: [{ id: 's1', eligible: false, reason: 'relay_off' }] })
    expect(screen.queryByText('Feed relay')).toBeNull()
    expect(hint()).toBeNull()
  })

  it('says nothing to someone who may not read Feed delivery, and does not ask', () => {
    state.permissions = []
    panel()
    expect(useFeedRelay).toHaveBeenCalledWith(false)
    expect(useFeedRelay).not.toHaveBeenCalledWith(true)
    expect(screen.queryByText('Feed relay')).toBeNull()
    expect(hint()).toBeNull()
  })

  it('has the label on a phone card', () => {
    render(
      <SharedFleetMobileCard
        sensor={{
          id: 's2',
          name: 'relay-1',
          region: 'ap',
          version: '',
          status: 'active',
          health: 'online',
          tools: [],
          current_jobs: 0,
          max_jobs: 0,
          created_at: '2026-10-01T00:00:00Z',
        }}
        relay
      />
    )
    expect(screen.getByText('Feed relay')).toBeInTheDocument()
  })
})

describe('SharedFleetMobileCard', () => {
  const base = {
    id: 's2',
    name: 'shared-ap-southeast-very-long-sensor-name-01',
    region: 'ap',
    status: 'disabled' as const,
    health: 'offline' as const,
    version: '',
    tools: [] as string[],
    current_jobs: 0,
    max_jobs: 0,
    created_at: '2026-10-01T00:00:00Z',
  }

  it('shows fixed slots: name and region, the state chips on a wrapping line, one facts line', () => {
    const { container } = render(<SharedFleetMobileCard sensor={base} />)
    expect(container.querySelector('[data-slot="fleet-card-title"]')).toHaveTextContent(
      `${base.name}ap`
    )
    const state = container.querySelector('[data-slot="fleet-card-state"]') as HTMLElement
    // The chips wrap instead of being cut at the card edge.
    expect(state.className).toContain('flex-wrap')
    expect(state.className).not.toContain('overflow-hidden')
    expect(within(state).getByText('Paused')).toBeInTheDocument()
    expect(within(state).getByText('Offline')).toBeInTheDocument()
    const facts = container.querySelector('[data-slot="meta-line"]') as HTMLElement
    expect(facts).toHaveTextContent('0 jobs')
    expect(facts).toHaveTextContent('Not seen yet')
  })

  it('leaves out an empty version and tools instead of showing a dash, and has no label/value grid', () => {
    const { container } = render(<SharedFleetMobileCard sensor={base} />)
    expect(container).not.toHaveTextContent(/\bv\d/)
    expect(
      Array.from(container.querySelectorAll('span, p')).some((e) => e.textContent?.trim() === '-')
    ).toBe(false)
    expect(container.querySelector('[data-slot="fleet-card-tools"]')).toBeNull()
    expect(container.querySelector('dl, dt, dd')).toBeNull()
  })

  it('shows the version, jobs against capacity, last seen and the tools when present', () => {
    const { container } = render(
      <SharedFleetMobileCard
        sensor={{
          ...base,
          version: 'v1.2.3',
          tools: ['nuclei', 'httpx'],
          current_jobs: 1,
          max_jobs: 4,
          last_seen_at: new Date().toISOString(),
        }}
      />
    )
    const facts = container.querySelector('[data-slot="meta-line"]') as HTMLElement
    expect(facts).toHaveTextContent('v1.2.3')
    expect(facts).toHaveTextContent('1 of 4 jobs')
    expect(facts).toHaveTextContent('Seen')
    expect(container.querySelector('[data-slot="fleet-card-tools"]')).toHaveTextContent(
      'nuclei, httpx'
    )
  })
})
