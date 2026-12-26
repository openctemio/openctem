import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'

import { TooltipProvider } from '@/components/ui/tooltip'
import { ApiClientError } from '@/lib/api/error-handler'

import { isPoolInUseError } from '../lib/errors'
import { isPublicAddress, needsReachAnswer, reachFacts, suggestsInternet } from '../lib/reach'
import type { ProxyPool } from '../types'

Element.prototype.hasPointerCapture ??= () => false
Element.prototype.releasePointerCapture ??= () => {}
Element.prototype.scrollIntoView ??= () => {}
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

let pools: ProxyPool[] = []
let assignments: { sensor_id: string; mode: string; pool_id?: string }[] = []
const calls: string[] = []
const updatePool = vi.fn(async (..._a: unknown[]): Promise<unknown> => void calls.push('answer'))
const setAssignment = vi.fn(async (..._a: unknown[]): Promise<unknown> => void calls.push('assign'))
const saveList = vi.fn(async (..._a: unknown[]): Promise<unknown> => ({}))
const createPool = vi.fn(async (..._a: unknown[]): Promise<unknown> => ({}))
const scannerAddresses = {
  data: {
    items: [
      { address: '203.0.113.24', kind: 'proxy_exit', pool_id: 'p2' },
      { address: '198.51.100.7', kind: 'proxy_exit', pool_id: 'other' },
      { address: '192.0.2.10', kind: 'sensor', sensor_id: 's1' },
    ],
    cidrs: [],
  },
  mutate: vi.fn(),
}
vi.mock('../api/use-proxy-pools', () => ({
  PROXY_HEALTH_REFRESH_MS: 30_000,
  useProxyPools: () => ({ data: { items: pools }, isLoading: false, mutate: vi.fn() }),
  useProxyAssignments: () => ({ data: { items: assignments }, isLoading: false, mutate: vi.fn() }),
  useScannerAddresses: () => {
    calls.push('addresses')
    return scannerAddresses
  },
  invalidateProxyPools: vi.fn(),
  createProxyPool: (...a: unknown[]) => createPool(...a),
  updateProxyPool: (...a: unknown[]) => updatePool(...a),
  saveProxyEndpoints: (...a: unknown[]) => saveList(...a),
  setProxyAssignment: (...a: unknown[]) => setAssignment(...a),
}))
let perms: string[] = []
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => perms.includes(p), isLoading: false }),
  useHasPermission: (p: string) => perms.includes(p),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { PoolCard } from '../components/pool-card'
import { PoolDialog } from '../components/pool-dialog'
import { SensorNetworkPathSection } from '../components/sensor-network-path-section'

const INTERNET = /Out to the internet/
const NETWORK = /Into your network/
const WRITE = ['sensors:egress:read', 'sensors:egress:write']

function pool(over: Partial<ProxyPool> = {}): ProxyPool {
  return {
    id: 'p2',
    name: 'Segment A',
    description: '',
    enabled: true,
    is_default: false,
    strategy: 'sticky',
    revision: 1,
    assigned_sensors: 0,
    carries: 'public',
    carries_confirmed: false,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
    endpoints_text: 'http://203.0.113.24:3128',
    endpoints: [
      {
        id: 'e1',
        scheme: 'http',
        host: '203.0.113.24',
        port: 3128,
        label: '',
        priority: 0,
        enabled: true,
        has_credentials: false,
        health: {
          state: 'healthy',
          score: 1,
          consecutive_failures: 0,
          ok_total: 1,
          fail_total: 0,
          handshake_ms_p95: 1,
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

beforeEach(() => {
  perms = WRITE
  pools = [pool()]
  assignments = []
  calls.length = 0
  vi.clearAllMocks()
})

const saves = () => calls.filter((c) => c !== 'addresses')

function renderSensor() {
  render(
    <TooltipProvider>
      <SensorNetworkPathSection
        sensorId="s1"
        capabilities={['egress.upstream@1', 'net.confined@1', 'egress.validate@1']}
      />
    </TooltipProvider>
  )
}
async function choosePool() {
  renderSensor()
  fireEvent.click(screen.getByRole('combobox'))
  fireEvent.click(await screen.findByRole('option', { name: 'Segment A' }))
}

describe('choosing a pool for a sensor', () => {
  it('asks where the pool leads, with nothing chosen, and saves the answer first', async () => {
    await choosePool()
    const dialog = within(await screen.findByRole('dialog'))
    for (const r of dialog.getAllByRole('radio')) expect(r).not.toBeChecked()
    // Without an answer nothing is sent and the question is marked.
    fireEvent.click(dialog.getByRole('button', { name: 'Use this pool' }))
    expect(dialog.getByRole('alert')).toHaveTextContent('Choose where this proxy leads')
    expect(updatePool).not.toHaveBeenCalled()
    expect(setAssignment).not.toHaveBeenCalled()

    fireEvent.click(dialog.getByRole('radio', { name: NETWORK }))
    fireEvent.click(dialog.getByRole('button', { name: 'Use this pool' }))
    await waitFor(() => expect(saves()).toEqual(['answer', 'assign']))
    expect(updatePool).toHaveBeenCalledWith('p2', { carries: 'all' })
    expect(setAssignment).toHaveBeenCalledWith('s1', { mode: 'pool', pool_id: 'p2' })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('shows what was seen of this pool and this sensor', async () => {
    await choosePool()
    const facts = await screen.findByTestId('reach-facts')
    expect(facts).toHaveTextContent('203.0.113.24')
    expect(facts).toHaveTextContent('192.0.2.10')
    expect(facts).not.toHaveTextContent('198.51.100.7')
  })

  it('suggests only the internet, and only for a proxy at a public address', async () => {
    await choosePool()
    const dialog = within(await screen.findByRole('dialog'))
    expect(dialog.getAllByText('Suggested')).toHaveLength(1)
    expect(
      dialog.getByRole('radio', { name: /Out to the internet.*Suggested/ })
    ).toBeInTheDocument()
  })

  it('assigns nothing when the answer cannot be saved, and stays open', async () => {
    updatePool.mockRejectedValueOnce(new Error('no'))
    await choosePool()
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.click(dialog.getByRole('radio', { name: INTERNET }))
    fireEvent.click(dialog.getByRole('button', { name: 'Use this pool' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalled())
    expect(setAssignment).not.toHaveBeenCalled()
    expect(await dialog.findByRole('alert')).toHaveTextContent('The answer was not saved.')
  })

  it('says that only the assignment failed, and a second press repeats only that', async () => {
    setAssignment.mockRejectedValueOnce(new ApiClientError('The sensor is gone', 'NOT_FOUND', 404))
    await choosePool()
    const dialog = within(await screen.findByRole('dialog'))
    fireEvent.click(dialog.getByRole('radio', { name: NETWORK }))
    const use = dialog.getByRole('button', { name: 'Use this pool' })
    fireEvent.click(use)
    expect(await dialog.findByRole('alert')).toHaveTextContent(
      'The answer is saved, but this sensor does not use the pool yet. '
    )
    expect(use).toBeEnabled()
    fireEvent.click(use)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(updatePool).toHaveBeenCalledTimes(1)
    expect(setAssignment).toHaveBeenCalledTimes(2)
  })

  it('saves another answer chosen after the assignment failed', async () => {
    setAssignment.mockRejectedValueOnce(new Error('no'))
    await choosePool()
    const dialog = within(await screen.findByRole('dialog'))
    const use = dialog.getByRole('button', { name: 'Use this pool' })
    fireEvent.click(dialog.getByRole('radio', { name: NETWORK }))
    fireEvent.click(use)
    await dialog.findByRole('alert')
    fireEvent.click(dialog.getByRole('radio', { name: INTERNET }))
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument()
    fireEvent.click(use)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(updatePool).toHaveBeenLastCalledWith('p2', { carries: 'public' })
  })

  it('asks for the scanner addresses only when the question opens', async () => {
    renderSensor()
    expect(calls).not.toContain('addresses')
    fireEvent.click(screen.getByRole('combobox'))
    fireEvent.click(await screen.findByRole('option', { name: 'Segment A' }))
    await screen.findByRole('dialog')
    expect(calls).toContain('addresses')
  })

  it('does not ask again once answered', async () => {
    pools = [pool({ carries_confirmed: true })]
    await choosePool()
    await waitFor(() => expect(setAssignment).toHaveBeenCalled())
    expect(updatePool).not.toHaveBeenCalled()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('asks when the server says that nobody answered', async () => {
    pools = [pool({ carries_confirmed: true })]
    setAssignment.mockRejectedValueOnce(new ApiClientError('x', 'PROXY_POOL_REACH_UNANSWERED', 409))
    await choosePool()
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
  })

  it('asks on the sensor that already uses an unanswered pool', () => {
    pools = [pool({ carries: 'all', assigned_sensors: 1 })]
    assignments = [{ sensor_id: 's1', mode: 'pool', pool_id: 'p2' }]
    renderSensor()
    expect(screen.getByTestId('reach-question')).toBeInTheDocument()
  })
})

describe('the pool card', () => {
  const card = (p: ProxyPool, canWrite = true) =>
    render(
      <TooltipProvider>
        <PoolCard pool={p} canWrite={canWrite} onEdit={() => {}} />
      </TooltipProvider>
    )

  it('asks about a pool in use and sends the pressed answer', async () => {
    card(pool({ carries: 'all', assigned_sensors: 2 }))
    fireEvent.click(screen.getByRole('button', { name: 'Out to the internet' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalledWith('p2', { carries: 'public' }))
  })

  it('shows the question without buttons to a person who cannot change it', () => {
    card(pool({ carries: 'all', assigned_sensors: 1 }), false)
    const q = within(screen.getByTestId('reach-question'))
    expect(q.queryByRole('button')).not.toBeInTheDocument()
  })

  it('does not ask about a pool no sensor uses, and shows an answer that was given', () => {
    const { unmount } = card(pool())
    expect(screen.queryByTestId('reach-question')).not.toBeInTheDocument()
    expect(screen.queryByTestId('pool-reach')).not.toBeInTheDocument()
    unmount()
    card(
      pool({
        carries: 'all',
        carries_confirmed: true,
        carries_confirmed_at: '2026-12-12T08:00:00Z',
      })
    )
    expect(screen.getByTestId('pool-reach')).toHaveTextContent('Leads into your network')
  })
})

describe('the pool dialog', () => {
  const open = (p: ProxyPool | null, asDefault = false) =>
    render(
      <TooltipProvider>
        <PoolDialog open onOpenChange={() => {}} pool={p} asDefault={asDefault} />
      </TooltipProvider>
    )

  it('needs the answer for a new pool', async () => {
    open(null)
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'seg' } })
    fireEvent.change(screen.getByTestId('proxy-paste-list'), {
      target: { value: 'http://203.0.113.24:3128' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Choose where this proxy leads')).toBeInTheDocument()
    expect(createPool).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('radio', { name: INTERNET }))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(createPool).toHaveBeenCalledWith(expect.objectContaining({ carries: 'public' }))
    )
  })

  it('does not send an answer nobody gave when another field changes', async () => {
    open(pool({ carries: 'all', assigned_sensors: 1 }))
    for (const r of screen.getAllByRole('radio')) expect(r).not.toBeChecked()
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'renamed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalled())
    expect(updatePool.mock.calls[0][1]).not.toHaveProperty('carries')
  })

  it('sends only the fields the person changed', async () => {
    const { unmount } = open(pool())
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'renamed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalledWith('p2', { name: 'renamed' }))
    unmount()

    updatePool.mockClear()
    open(pool())
    fireEvent.click(screen.getByLabelText('Enabled'))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(updatePool).toHaveBeenCalledWith('p2', { enabled: false }))
  })

  it('asks again when the added proxy may be outside, and sends the answer with the list', async () => {
    const confirm = new ApiClientError('x', 'PROXY_POOL_REACH_CONFIRM', 409)
    for (const asDefault of [false, true]) {
      saveList.mockReset().mockRejectedValueOnce(confirm)
      updatePool.mockClear()
      const { unmount } = open(pool({ carries: 'all', carries_confirmed: true }), asDefault)
      fireEvent.change(screen.getByTestId('proxy-paste-list'), {
        target: { value: 'http://198.51.100.9:3128' },
      })
      fireEvent.click(screen.getByRole('button', { name: 'Save' }))
      expect(await screen.findByText(/may be outside/)).toBeInTheDocument()
      expect(updatePool).not.toHaveBeenCalled()
      for (const r of screen.getAllByRole('radio')) expect(r).not.toBeChecked()

      // Without a choice it stays asked.
      await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled())
      fireEvent.click(screen.getByRole('button', { name: 'Save' }))
      expect(saveList).toHaveBeenCalledTimes(1)

      fireEvent.click(screen.getByRole('radio', { name: NETWORK }))
      fireEvent.click(screen.getByRole('button', { name: 'Save' }))
      await waitFor(() =>
        expect(saveList).toHaveBeenLastCalledWith('p2', 'http://198.51.100.9:3128', 'all')
      )
      // Nothing but the list changed.
      await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled())
      expect(updatePool).not.toHaveBeenCalled()
      unmount()
    }
  })

  it('does not ask about the organization default', () => {
    open(null, true)
    expect(screen.queryByTestId('reach-field')).not.toBeInTheDocument()
  })
})

describe('helpers', () => {
  it('knows public addresses; a name is never one', () => {
    for (const a of ['203.0.113.24', '8.8.8.8', '172.32.0.1', '2001:4860:4860::8888'])
      expect(isPublicAddress(a), a).toBe(true)
    for (const a of ['10.0.0.5', '172.16.0.1', '192.168.1.1', '100.64.0.1', '169.254.1.1'])
      expect(isPublicAddress(a), a).toBe(false)
    for (const a of [
      '127.0.0.1',
      'fd00::1',
      'fe80::1',
      '::1',
      'proxy.example.com',
      '2001.example.com',
    ])
      expect(isPublicAddress(a), a).toBe(false)
    expect(suggestsInternet([{ host: '10.0.0.5' }, { host: 'proxy.example.com' }])).toBe(false)
  })

  it('asks only about an unanswered pool that sensors use', () => {
    expect(needsReachAnswer({ carries_confirmed: false, assigned_sensors: 1 })).toBe(true)
    expect(needsReachAnswer({ carries_confirmed: false, assigned_sensors: 0 })).toBe(false)
    expect(needsReachAnswer({ carries_confirmed: true, assigned_sensors: 1 })).toBe(false)
  })

  it('lists each address once', () => {
    const p = pool()
    expect(
      reachFacts({ ...p, endpoints: [...p.endpoints, ...p.endpoints] }, 's1', []).proxies
    ).toEqual(['203.0.113.24'])
  })

  it('does not call another refusal of a pool "in use"', () => {
    const err = (code: string) => new ApiClientError('x', code, 409)
    expect(isPoolInUseError(err('PROXY_POOL_IN_USE'))).toBe(true)
    expect(isPoolInUseError(err('PROXY_POOL_REACH_UNANSWERED'))).toBe(false)
  })
})
