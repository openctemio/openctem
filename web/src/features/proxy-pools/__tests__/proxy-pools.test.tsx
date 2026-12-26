import { beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'

import { ApiClientError } from '@/lib/api/error-handler'
import { TooltipProvider } from '@/components/ui/tooltip'

import { endpointUrl, maskPasteText } from '../lib/mask'
import type { ProxyPool } from '../types'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
// Radix Select uses pointer capture and scrollIntoView, which jsdom lacks.
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.releasePointerCapture ??= () => {}
Element.prototype.scrollIntoView ??= () => {}

let pools: ProxyPool[] = []
let assignments: { sensor_id: string; mode: string; pool_id?: string }[] = []
const saveEndpoints = vi.fn()
const createPool = vi.fn()
const deletePool = vi.fn()
const setAssignment = vi.fn()
const patchEndpoint = vi.fn()

let poolsError: unknown
let assignmentsPending = false
const poolsMutate = vi.fn()
const assignmentsMutate = vi.fn()
const updatePool = vi.fn().mockResolvedValue({})
const poolsCalls: unknown[][] = []
vi.mock('../api/use-proxy-pools', () => ({
  PROXY_HEALTH_REFRESH_MS: 30_000,
  useProxyPools: (...args: unknown[]) => (
    poolsCalls.push(args),
    {
      data: poolsError ? undefined : { items: pools },
      isLoading: false,
      error: poolsError,
      mutate: poolsMutate,
    }
  ),
  useProxyAssignments: () => ({
    data: assignmentsPending ? undefined : { items: assignments },
    isLoading: assignmentsPending,
    error: undefined,
    mutate: assignmentsMutate,
  }),
  useScannerAddresses: () => ({
    data: { items: [], cidrs: [] },
    isLoading: false,
    error: undefined,
    mutate: vi.fn(),
  }),
  invalidateProxyPools: vi.fn(),
  createProxyPool: (...a: unknown[]) => createPool(...a),
  updateProxyPool: (...a: unknown[]) => updatePool(...a),
  deleteProxyPool: (...a: unknown[]) => deletePool(...a),
  saveProxyEndpoints: (...a: unknown[]) => saveEndpoints(...a),
  updateProxyEndpoint: (...a: unknown[]) => patchEndpoint(...a),
  setProxyAssignment: (...a: unknown[]) => setAssignment(...a),
}))

let fleet: unknown[] = []
vi.mock('@/lib/api/sensor-hooks', () => ({
  useAllSensors: (_cfg: unknown, enabled = true) => ({
    data: enabled ? { items: fleet } : undefined,
    isLoading: false,
  }),
}))

let perms: string[] = []
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => perms.includes(p), isLoading: false }),
  useHasPermission: (p: string) => perms.includes(p),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { ProxyPoolsPanel } from '../components/proxy-pools-panel'
import {
  SensorNetworkPathSection,
  pathRequest,
  pathWarning,
} from '../components/sensor-network-path-section'

const ALL = ['sensors:egress:read', 'sensors:egress:write', 'sensors:egress:delete']

function pool(over: Partial<ProxyPool> = {}): ProxyPool {
  return {
    id: 'p1',
    name: 'Corp egress',
    description: '',
    enabled: true,
    is_default: true,
    strategy: 'sticky',
    revision: 3,
    assigned_sensors: 0,
    carries: 'all',
    carries_confirmed: true,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
    endpoints_text: 'socks5://••••@10.0.0.5:1080#dc1\nhttp://proxy.corp.example:3128',
    endpoints: [
      {
        id: 'e1',
        scheme: 'socks5',
        host: '10.0.0.5',
        port: 1080,
        label: 'dc1',
        priority: 0,
        enabled: true,
        has_credentials: true,
        health: {
          state: 'quarantined',
          score: 0.42,
          consecutive_failures: 5,
          ok_total: 10,
          fail_total: 5,
          handshake_ms_p95: 120,
          last_error: 'proxy_down: connection refused',
          last_ok_at: '2026-10-01T00:00:00Z',
          last_failure_at: null,
          quarantined_until: '2026-10-21T10:00:00Z',
        },
      },
      {
        id: 'e2',
        scheme: 'http',
        host: 'proxy.corp.example',
        port: 3128,
        label: '',
        priority: 1,
        enabled: true,
        has_credentials: false,
        health: {
          state: 'healthy',
          score: 0.92,
          consecutive_failures: 0,
          ok_total: 1,
          fail_total: 0,
          handshake_ms_p95: 10,
          last_error: '',
          last_ok_at: null,
          last_failure_at: null,
          quarantined_until: null,
        },
      },
    ],
    ...over,
  }
}

function renderPanel() {
  return render(
    <TooltipProvider>
      <ProxyPoolsPanel />
    </TooltipProvider>
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  pools = [pool()]
  assignments = []
  perms = ALL
  poolsError = undefined
  assignmentsPending = false
  fleet = []
})

describe('Impact preview', () => {
  const old = {
    id: 'a',
    name: 'legacy-sensor',
    status: 'active',
    type: 'sensor',
    execution_mode: 'daemon',
    reported: { capabilities: [] },
  }
  it('names the sensors it would hold back before the default pool is turned on', async () => {
    pools = [pool({ enabled: false })]
    fleet = [old]
    perms = [...ALL, 'sensors:read']
    renderPanel()
    expect(screen.queryByTestId('proxy-impact-list')).toBeNull()
    fireEvent.click(screen.getByRole('switch', { name: 'Use proxies for scans' }))
    const dialog = within(await screen.findByRole('alertdialog'))
    expect(dialog.getByTestId('proxy-impact-unsupported')).toHaveTextContent('legacy-sensor')
    expect(dialog.getByText('Turning proxies on holds back 1 sensor')).toBeInTheDocument()
    expect(updatePool).not.toHaveBeenCalled()
    fireEvent.click(dialog.getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalledWith('p1', { enabled: true }))
  })
  it('shows no preview without sensors:read', async () => {
    pools = [pool({ enabled: false })]
    fleet = [old]
    renderPanel()
    fireEvent.click(screen.getByRole('switch', { name: 'Use proxies for scans' }))
    await screen.findByRole('alertdialog')
    expect(screen.queryByTestId('proxy-impact-list')).toBeNull()
  })
  it('keeps listing held-back sensors while the default pool is on', () => {
    fleet = [old]
    perms = [...ALL, 'sensors:read']
    renderPanel()
    expect(screen.getByTestId('proxy-impact-unsupported')).toHaveTextContent('legacy-sensor')
  })
})

describe('Proxies page', () => {
  it('never shows a credential: endpoint urls carry no userinfo, a lock marks stored ones', () => {
    pools = [pool({ endpoints_text: 'socks5://user:hunter2@10.0.0.5:1080#dc1' })]
    renderPanel()
    expect(screen.getAllByTestId('proxy-lock')).toHaveLength(1)
    expect(screen.getByText('socks5://10.0.0.5:1080')).toBeInTheDocument()
    expect(document.body.innerHTML).not.toMatch(/user:|hunter2/)
  })

  it('masks userinfo in the edit dialog even if a response carried real credentials', async () => {
    pools = [pool({ endpoints_text: 'socks5://user:hunter2@10.0.0.5:1080#dc1' })]
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: 'Edit Corp egress' }))
    const dialog = within(await screen.findByRole('dialog'))
    const field = dialog.getByTestId('proxy-paste-list') as HTMLTextAreaElement
    expect(field.value).toBe('socks5://••••@10.0.0.5:1080#dc1')
    expect(document.body.innerHTML).not.toContain('hunter2')
    expect(maskPasteText('http://a:b@h:1')).toBe('http://••••@h:1')
    expect(maskPasteText('http://••••@h:1')).toBe('http://••••@h:1')
  })

  it('renders state, quarantine, score, connect time, connections and last error per proxy', () => {
    expect(endpointUrl({ scheme: 'socks5', host: '::1', port: 1 })).toBe('socks5://[::1]:1')
    renderPanel()
    const table = within(screen.getByTestId('proxy-endpoint-table'))
    const rows = table.getAllByRole('row').slice(1)
    expect(rows).toHaveLength(2)
    expect(rows[0].textContent).toContain('Quarantined')
    expect(rows[0].textContent).toContain('until')
    expect(rows[0].textContent).toContain('42%')
    expect(rows[0].textContent).toContain('120 ms')
    expect(rows[0].textContent).toContain('10 ok, 5 failed')
    expect(rows[0].textContent).toContain('proxy_down: connection refused')
    expect(rows[1].textContent).toContain('Healthy')
  })

  it('summarizes each pool and the organization health', () => {
    renderPanel()
    expect(screen.getByTestId('pool-health-summary')).toHaveTextContent(
      '2 proxies, 1 healthy, 1 quarantined'
    )
    expect(screen.getByText('Sticky by target')).toBeInTheDocument()
    expect(screen.getByText('Proxies in use')).toBeInTheDocument()
  })

  it('re-reads pool health on an interval while the page is open', () => {
    poolsCalls.length = 0
    renderPanel()
    expect(poolsCalls).toContainEqual([true, 30_000])
  })

  it('edits the default pool list in the shared dialog with PUT endpoints', async () => {
    saveEndpoints.mockResolvedValue({})
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: 'Edit Corp egress' }))
    const dialog = within(await screen.findByRole('dialog'))
    expect(dialog.queryByLabelText('Enabled')).toBeNull()
    fireEvent.change(dialog.getByTestId('proxy-paste-list'), {
      target: { value: 'socks5://••••@10.0.0.5:1080#dc1' },
    })
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(saveEndpoints).toHaveBeenCalledWith('p1', 'socks5://••••@10.0.0.5:1080#dc1')
    )
    // Only the list changed, so only the list is sent.
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(updatePool).not.toHaveBeenCalled()
  })

  it('creates the default pool off when none exists, from the empty state', async () => {
    pools = []
    createPool.mockResolvedValue({})
    renderPanel()
    expect(screen.queryByRole('switch', { name: 'Use proxies for scans' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Add proxies' }))
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.change(dialog.getByTestId('proxy-paste-list'), {
      target: { value: 'socks5://u:p@10.0.0.9:1080' },
    })
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(createPool).toHaveBeenCalledWith({
        name: 'Organization default',
        description: '',
        strategy: 'sticky',
        enabled: false,
        is_default: true,
        endpoints_text: 'socks5://u:p@10.0.0.9:1080',
      })
    )
  })

  it('cannot turn proxies on without a proxy (it would fail every scan closed)', () => {
    pools = [pool({ enabled: false, endpoints: [], endpoints_text: '' })]
    renderPanel()
    // No switch to turn on until there is a proxy: the empty state says what to do.
    expect(screen.queryByRole('switch', { name: 'Use proxies for scans' })).toBeNull()
    expect(screen.getByText('No proxies yet')).toBeInTheDocument()
  })

  it('asks before turning proxies off, then saves at once', async () => {
    renderPanel()
    fireEvent.click(screen.getByRole('switch', { name: 'Use proxies for scans' }))
    const dialog = within(await screen.findByRole('alertdialog'))
    expect(dialog.getByText(/directly from their own address/)).toBeInTheDocument()
    fireEvent.click(dialog.getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalledWith('p1', { enabled: false }))
  })

  it('blocks emptying an enabled default pool in the dialog', async () => {
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: 'Edit Corp egress' }))
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.change(dialog.getByTestId('proxy-paste-list'), { target: { value: '' } })
    expect(dialog.getByTestId('pool-needs-proxy')).toHaveTextContent('Turn proxies off')
    // Save stays pressable; pressing it sends nothing and marks the list.
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect(await dialog.findByTestId('proxy-paste-error')).toHaveTextContent('Turn proxies off')
    expect(saveEndpoints).not.toHaveBeenCalled()
    expect(updatePool).not.toHaveBeenCalled()
  })

  it('shows the server validation error with its line inline', async () => {
    saveEndpoints.mockRejectedValue(
      new ApiClientError('line 2: host is not allowed', 'INVALID_PROXY_ENDPOINT', 400)
    )
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: 'Edit Corp egress' }))
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.change(dialog.getByTestId('proxy-paste-list'), {
      target: { value: 'socks5://localhost:1' },
    })
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect(await dialog.findByTestId('proxy-paste-error')).toHaveTextContent(
      'line 2: host is not allowed'
    )
  })

  it('without write permission nothing can be changed', () => {
    perms = ['sensors:egress:read']
    renderPanel()
    expect(screen.getByRole('switch', { name: 'Use proxies for scans' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Edit Corp egress' })).toBeDisabled()
    expect(screen.queryByRole('button', { name: /Reset health/ })).toBeNull()
    expect(screen.getByRole('button', { name: 'New pool' })).toBeDisabled()
  })

  it('resets endpoint health with PATCH', async () => {
    patchEndpoint.mockResolvedValue({})
    renderPanel()
    fireEvent.click(screen.getAllByRole('button', { name: /Reset health/ })[0])
    await waitFor(() =>
      expect(patchEndpoint).toHaveBeenCalledWith('p1', 'e1', { reset_health: true })
    )
  })

  it('explains a pool that is still in use when delete answers 409', async () => {
    pools = [pool(), pool({ id: 'p2', name: 'Segment A', is_default: false })]
    deletePool.mockRejectedValue(new ApiClientError('pool in use', 'PROXY_POOL_IN_USE', 409))
    const { toast } = await import('sonner')
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: 'Delete Segment A' }))
    const confirm = await screen.findByRole('button', { name: 'Delete pool' })
    expect(confirm).toBeDisabled()
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'Segment A' } })
    fireEvent.click(confirm)
    await waitFor(() => expect(deletePool).toHaveBeenCalledWith('p2'))
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        expect.stringContaining('Sensors still use this pool')
      )
    )
  })

  it('disables Delete with a reason while sensors use the pool, and says "1 sensor"', () => {
    pools = [pool(), pool({ id: 'p2', name: 'Segment A', is_default: false, assigned_sensors: 1 })]
    renderPanel()
    expect(screen.getByRole('button', { name: 'Delete Segment A' })).toBeDisabled()
    expect(screen.getByLabelText(/Sensors still use this pool/)).toBeInTheDocument()
    expect(screen.getByText(/1 sensor assigned/)).toBeInTheDocument()
    expect(screen.queryByText(/1 sensors assigned/)).not.toBeInTheDocument()
  })

  it('does not toast when an endpoint is reset (the row updates in place)', async () => {
    patchEndpoint.mockResolvedValue({})
    const { toast } = await import('sonner')
    renderPanel()
    fireEvent.click(screen.getAllByRole('button', { name: /Reset health/ })[0])
    await waitFor(() => expect(patchEndpoint).toHaveBeenCalled())
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('without delete permission the delete button is disabled', () => {
    perms = ['sensors:egress:read', 'sensors:egress:write']
    pools = [pool(), pool({ id: 'p2', name: 'Segment A', is_default: false })]
    renderPanel()
    expect(screen.getByRole('button', { name: /Delete Segment A|permission/ })).toBeDisabled()
  })
})

describe('Health tiles filter the pool cards', () => {
  const proxy = (id: string, state: 'healthy' | 'probation' | 'quarantined') => ({
    ...pool().endpoints[1],
    id,
    health: { ...pool().endpoints[1].health, state },
  })
  const other = (id: string, name: string, state: 'healthy' | 'probation' | 'quarantined') =>
    pool({ id, name, is_default: false, endpoints: [proxy(`${id}-e`, state)] })
  const tile = (name: RegExp) => screen.getByRole('button', { name })

  it('a pressed tile keeps only the pools with a proxy in that state, and pressing again clears it', () => {
    pools = [
      pool(),
      other('p2', 'Zone A', 'healthy'),
      other('p3', 'Zone B', 'quarantined'),
      other('p4', 'Zone C', 'quarantined'),
    ]
    renderPanel()
    expect(screen.getAllByTestId('pool-row')).toHaveLength(3)
    expect(tile(/Proxies in use/)).toHaveAttribute('aria-pressed', 'true')
    expect(screen.queryByTestId('more-pools-shown')).toBeNull()

    fireEvent.click(tile(/Quarantined/))
    expect(tile(/Quarantined/)).toHaveAttribute('aria-pressed', 'true')
    expect(tile(/Proxies in use/)).toHaveAttribute('aria-pressed', 'false')
    expect(screen.getAllByTestId('pool-row')).toHaveLength(2)
    expect(screen.queryByText('Zone A')).toBeNull()
    expect(screen.getByTestId('more-pools-shown')).toHaveTextContent('Pools shown: 2 of 3')
    expect(screen.getByTestId('default-pool-card')).toBeInTheDocument()

    fireEvent.click(tile(/Quarantined/))
    expect(screen.getAllByTestId('pool-row')).toHaveLength(3)
    expect(tile(/Proxies in use/)).toHaveAttribute('aria-pressed', 'true')
    expect(screen.queryByTestId('more-pools-shown')).toBeNull()
  })

  it('the default tile clears the filter, and a state with no pool says so', () => {
    pools = [pool(), other('p2', 'Zone A', 'healthy')]
    renderPanel()
    fireEvent.click(tile(/Probation/))
    expect(screen.queryAllByTestId('pool-row')).toHaveLength(0)
    expect(screen.getByText('No pool has a proxy in this state')).toBeInTheDocument()
    fireEvent.click(tile(/Proxies in use/))
    expect(screen.getAllByTestId('pool-row')).toHaveLength(1)
  })
})

describe('New pool dialog', () => {
  function openNew() {
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: /New pool/ }))
  }

  it('blocks Save while the pool is enabled without a proxy', async () => {
    openNew()
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.change(dialog.getByLabelText('Name'), { target: { value: 'seg' } })
    expect(dialog.getByTestId('pool-needs-proxy')).toBeInTheDocument()
    // Save stays pressable; pressing it sends nothing and marks the list.
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect(await dialog.findByTestId('proxy-paste-error')).toHaveTextContent(
      'Add at least one proxy'
    )
    expect(createPool).not.toHaveBeenCalled()
    fireEvent.click(dialog.getByLabelText('Enabled'))
    expect(dialog.queryByTestId('pool-needs-proxy')).not.toBeInTheDocument()
    expect(dialog.queryByTestId('proxy-paste-error')).not.toBeInTheDocument()
  })

  // UX-395: one press, two messages, one look (they were 12 px and 14 px).
  it('draws the name and the list messages of one press in the same style', async () => {
    openNew()
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    const list = await dialog.findByTestId('proxy-paste-error')
    const alerts = dialog.getAllByRole('alert')
    expect(alerts.map((a) => a.textContent)).toEqual(
      expect.arrayContaining([expect.stringContaining('Give the pool a name')])
    )
    for (const a of alerts) expect(a.className).toBe(list.className)
    expect(list).toHaveClass('text-cap')
  })

  it('turns a pool off before emptying its list (the API refuses an enabled empty pool)', async () => {
    const order: string[] = []
    saveEndpoints.mockImplementation(async () => void order.push('list'))
    updatePool.mockImplementation(async () => void order.push('pool'))
    pools = [pool(), pool({ id: 'p2', name: 'Segment A', is_default: false })]
    renderPanel()
    fireEvent.click(screen.getByRole('button', { name: 'Edit Segment A' }))
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.change(dialog.getByTestId('proxy-paste-list'), { target: { value: '' } })
    fireEvent.click(dialog.getByLabelText('Enabled'))
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(order).toEqual(['pool', 'list']))
  })
})

describe('Sensor network path', () => {
  let capabilities: string[] | null = ['egress.upstream@1', 'net.confined@1', 'egress.validate@1']
  function renderSection() {
    pools = [pool(), pool({ id: 'p2', name: 'Segment A', is_default: false })]
    return render(
      <TooltipProvider>
        <SensorNetworkPathSection sensorId="s1" capabilities={capabilities} />
      </TooltipProvider>
    )
  }
  const choose = async (name: RegExp | string) => {
    fireEvent.click(screen.getByRole('combobox'))
    fireEvent.click(await screen.findByRole('option', { name }))
  }

  it('maps the select to the assignment body', () => {
    expect(pathRequest('inherit')).toEqual({ mode: 'inherit' })
    expect(pathRequest('direct')).toEqual({ mode: 'direct' })
    expect(pathRequest('pool:p2')).toEqual({ mode: 'pool', pool_id: 'p2' })
  })

  it('sends the chosen pool for this sensor', async () => {
    setAssignment.mockResolvedValue({})
    renderSection()
    await choose('Segment A')
    await waitFor(() =>
      expect(setAssignment).toHaveBeenCalledWith('s1', { mode: 'pool', pool_id: 'p2' })
    )
  })

  it('asks first when the chosen pool would leave the sensor without jobs', async () => {
    setAssignment.mockResolvedValue({})
    capabilities = []
    renderSection()
    await choose('Segment A')
    expect(await screen.findByText('This sensor would stop getting scan jobs')).toBeInTheDocument()
    expect(setAssignment).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Use the pool anyway' }))
    await waitFor(() =>
      expect(setAssignment).toHaveBeenCalledWith('s1', { mode: 'pool', pool_id: 'p2' })
    )
    capabilities = ['egress.upstream@1', 'net.confined@1', 'egress.validate@1']
  })

  it('does not toast a saved network path', async () => {
    setAssignment.mockResolvedValue({})
    const { toast } = await import('sonner')
    renderSection()
    await choose('Segment A')
    await waitFor(() => expect(setAssignment).toHaveBeenCalled())
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('shows the stored assignment and is read-only without write', () => {
    assignments = [{ sensor_id: 's1', mode: 'direct' }]
    perms = ['sensors:egress:read']
    renderSection()
    const select = screen.getByRole('combobox')
    expect(select).toHaveTextContent('Direct')
    expect(select).toBeDisabled()
  })

  it('never shows "Inherit" when the pools request failed: an error with Retry, and no select', () => {
    assignments = [{ sensor_id: 's1', mode: 'direct' }]
    poolsError = new Error('boom')
    renderSection()
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.queryByText(/Inherit/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(poolsMutate).toHaveBeenCalled()
    expect(assignmentsMutate).toHaveBeenCalled()
  })

  it('shows a skeleton, not "Inherit", while the assignments load', () => {
    assignmentsPending = true
    renderSection()
    expect(screen.getByTestId('network-path-skeleton')).toBeInTheDocument()
    expect(screen.queryByText(/Inherit/)).not.toBeInTheDocument()
  })

  it('asks before going direct while the organization default is on', async () => {
    setAssignment.mockResolvedValue({})
    renderSection()
    await choose('Direct')
    expect(await screen.findByText('Send this sensor direct?')).toBeInTheDocument()
    expect(setAssignment).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Go direct' }))
    await waitFor(() => expect(setAssignment).toHaveBeenCalledWith('s1', { mode: 'direct' }))
  })

  it('goes direct without asking when no default pool is on', async () => {
    setAssignment.mockResolvedValue({})
    pools = []
    render(
      <TooltipProvider>
        <SensorNetworkPathSection sensorId="s1" />
      </TooltipProvider>
    )
    await choose('Direct')
    await waitFor(() => expect(setAssignment).toHaveBeenCalledWith('s1', { mode: 'direct' }))
  })

  it('marks a disabled pool in the list', async () => {
    renderSection()
    pools = [pool(), pool({ id: 'p2', name: 'Segment A', is_default: false, enabled: false })]
    cleanup()
    render(
      <TooltipProvider>
        <SensorNetworkPathSection sensorId="s1" />
      </TooltipProvider>
    )
    fireEvent.click(screen.getByRole('combobox'))
    expect(
      await screen.findByRole('option', { name: 'Segment A (disabled, scans fail)' })
    ).toBeInTheDocument()
  })

  it('says why a pooled sensor gets no jobs, from what it reported', () => {
    const full = ['net.confined@1', 'egress.upstream@1', 'egress.validate@1']
    const on = [{ id: 'd', enabled: true, is_default: true }]
    const off = [{ id: 'p2', enabled: false, is_default: false }]
    // Its own pool is disabled: scans fail closed, whatever it reports.
    expect(pathWarning('pool:p2', off, full)).toBe('pool-disabled')
    // A pool applies and the sensor never reported, or lacks confinement.
    expect(pathWarning('inherit', on, null)).toBe('unsupported')
    expect(pathWarning('inherit', on, ['egress.upstream@1'])).toBe('unsupported')
    // Scans run through the pool; validation waits for a newer sensor.
    expect(pathWarning('inherit', on, ['net.confined@1', 'egress.upstream@1'])).toBe(
      'validate-waits'
    )
    expect(pathWarning('inherit', on, full)).toBeNull()
    // No pool applies: Direct, or Inherit without an enabled default.
    expect(pathWarning('direct', on, null)).toBeNull()
    expect(pathWarning('inherit', [{ id: 'd', enabled: false, is_default: true }], null)).toBeNull()
  })

  it('shows the warning for a sensor without proxy support under the default pool', () => {
    pools = [pool()]
    render(
      <TooltipProvider>
        <SensorNetworkPathSection sensorId="s1" capabilities={['validate']} />
      </TooltipProvider>
    )
    expect(screen.getByText('This sensor receives no scan jobs')).toBeInTheDocument()
  })

  it('renders nothing without read permission', () => {
    perms = []
    const { container } = renderSection()
    expect(container.textContent).toBe('')
  })
})
