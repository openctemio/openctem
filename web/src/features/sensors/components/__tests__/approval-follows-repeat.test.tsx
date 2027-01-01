/**
 * A sensor may ask again with the same token while its approval is open
 * (server docs/architecture/sensor-pairing.md). The dialog then shows the
 * new request and says why, and nothing picked for the old one is kept.
 */
import { useSyncExternalStore } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'

Element.prototype.scrollIntoView ??= () => {}

const api = vi.hoisted(() => {
  const listeners = new Set<() => void>()
  let pending: unknown[] = []
  return {
    approve: vi.fn(),
    reject: vi.fn(),
    refresh: vi.fn(),
    pending: () => pending,
    /** The waiting list as the platform now answers it. */
    answer: (items: unknown[]) => {
      pending = items
      listeners.forEach((l) => l())
    },
    subscribe: (l: () => void) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
  }
})

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 'org-1', slug: 'acme', name: 'Acme', role: 'owner' } }),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: { SensorsPair: 'sensors:pair', SensorsApprove: 'sensors:approve' },
  useHasPermission: (p?: string) => p === 'sensors:pair' || p === 'sensors:approve',
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: { data: [] } }) }))
vi.mock('@/lib/api/sensor-hooks', () => ({ invalidateSensorsCache: vi.fn(async () => undefined) }))
vi.mock('@/lib/api/sensor-pairing-hooks', () => ({
  approvePairing: api.approve,
  rejectPairing: api.reject,
}))
vi.mock('@/lib/api/sensor-enrollment-hooks', () => ({
  useEnrollmentTokens: () => ({ data: { items: [] }, isLoading: false }),
  usePendingPairings: () => ({
    data: { items: useSyncExternalStore(api.subscribe, api.pending, api.pending) },
  }),
  refreshPendingPairings: api.refresh,
}))

import { EnrollmentTokensPanel } from '../enrollment-tokens-panel'

const NOTE = 'The sensor asked again. Check the new code.'

const request = (over: Record<string, unknown> = {}) => ({
  id: 'first',
  mode: 'forward',
  status: 'pending',
  sas: '512 · tiger · violet · anchor',
  fingerprint_choices: ['108 · apple · river · stone', '512 · tiger · violet · anchor'],
  key_fingerprint: 'SHA256:abc',
  host_facts: { hostname: 'node-7', sensor_version: '0.45.0' },
  organization_id: 'org-1',
  organization_name: 'Acme',
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 9 * 60_000).toISOString(),
  step_up: 'password',
  ...over,
})
const repeated = () =>
  request({
    id: 'second',
    sas: '640 · maple · cobalt · harbor',
    fingerprint_choices: ['640 · maple · cobalt · harbor', '215 · lemon · meadow · flint'],
  })

async function openAndPick() {
  const user = userEvent.setup()
  render(<EnrollmentTokensPanel />)
  await user.click(screen.getByRole('button', { name: 'Review' }))
  const dialog = await screen.findByRole('dialog')
  const name = within(dialog).getByDisplayValue('node-7')
  await user.clear(name)
  await user.type(name, 'edge-gw')
  await user.click(within(dialog).getByRole('radio', { name: '512, tiger, violet, anchor' }))
  await user.type(dialog.querySelector('input[type="password"]')!, 'secret-1')
  return { user, dialog }
}

describe('an open approval follows a sensor that asked again', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.refresh.mockImplementation(async () => undefined)
    act(() => api.answer([request()]))
  })

  it('shows the new fingerprints, says why and forgets the pick', async () => {
    const { user, dialog } = await openAndPick()
    expect(within(dialog).queryByText(NOTE)).toBeNull()
    act(() => api.answer([repeated()]))

    expect(await within(dialog).findByText(NOTE)).toBeInTheDocument()
    expect(within(dialog).queryByRole('radio', { name: '512, tiger, violet, anchor' })).toBeNull()
    const codes = within(dialog).getAllByRole('radio', { name: /^\d+, \w+, \w+, \w+$/ })
    expect(codes.length).toBeGreaterThan(1)
    for (const r of codes) expect(r).not.toBeChecked()
    expect(within(dialog).getByRole('button', { name: 'Approve into Acme' })).toBeDisabled()
    // Signing in confirms one request: it is asked again for the new one.
    expect(dialog.querySelector('input[type="password"]')).toHaveValue('')
    // What does not depend on the code stays as typed.
    expect(within(dialog).getByDisplayValue('edge-gw')).toBeInTheDocument()

    api.approve.mockResolvedValue({ status: 'approved' })
    await user.click(within(dialog).getByRole('radio', { name: '640, maple, cobalt, harbor' }))
    await user.type(dialog.querySelector('input[type="password"]')!, 'secret-1')
    await user.click(within(dialog).getByRole('button', { name: 'Approve into Acme' }))
    await waitFor(() =>
      expect(api.approve).toHaveBeenCalledWith(
        'second',
        expect.objectContaining({ fingerprint: '640 · maple · cobalt · harbor', name: 'edge-gw' })
      )
    )
  })

  it.each(['Approve into Acme', 'Reject'])(
    '%s on the replaced request asks for the list again and shows the new one',
    async (button) => {
      const gone = new ApiClientError(NOTE, 'PAIRING_REPLACED', 409)
      api.approve.mockRejectedValue(gone)
      api.reject.mockRejectedValue(gone)
      api.refresh.mockImplementation(async () => act(() => api.answer([repeated()])))
      const { user, dialog } = await openAndPick()
      await user.click(within(dialog).getByRole('button', { name: button }))

      expect(
        await within(dialog).findByRole('radio', { name: '640, maple, cobalt, harbor' })
      ).not.toBeChecked()
      // Said once, not once per place.
      expect(within(dialog).getAllByText(NOTE)).toHaveLength(1)
      expect(api.refresh).toHaveBeenCalled()
    }
  )

  it('says it also when the list has no newer request yet', async () => {
    api.approve.mockRejectedValue(new ApiClientError(NOTE, 'PAIRING_REPLACED', 409))
    const { user, dialog } = await openAndPick()
    await user.click(within(dialog).getByRole('button', { name: 'Approve into Acme' }))
    expect(await within(dialog).findByText(NOTE)).toBeInTheDocument()
  })

  it('never moves to the request of another sensor', async () => {
    const { dialog } = await openAndPick()
    act(() => api.answer([repeated()].map((r) => ({ ...r, key_fingerprint: 'SHA256:other' }))))
    expect(within(dialog).queryByRole('radio', { name: '640, maple, cobalt, harbor' })).toBeNull()
    expect(within(dialog).queryByText(NOTE)).toBeNull()
  })

  it('stays closed after a wrong pick, also when the sensor starts over', async () => {
    api.approve.mockRejectedValue(new ApiClientError('closed', 'FINGERPRINT_MISMATCH', 409))
    const { user, dialog } = await openAndPick()
    await user.click(within(dialog).getByRole('button', { name: 'Approve into Acme' }))
    expect(await within(dialog).findByTestId('pairing-closed')).toBeInTheDocument()
    act(() => api.answer([repeated()]))
    expect(within(dialog).queryByRole('radio')).toBeNull()
    expect(within(dialog).queryByText(NOTE)).toBeNull()
  })

  // The same key can also come back with a console code. That is another
  // question (which sensor it replaces, whether it may be trusted), so it is
  // reviewed from the start.
  const replaces = (id: string) => ({ repair_sensor_id: id, repair_sensor_name: `sensor-${id}` })
  it.each([
    ['adds a sensor', 'replaces one', {}, replaces('a')],
    ['replaces a sensor', 'replaces another', replaces('a'), replaces('b')],
    ['replaces a sensor', 'adds one', replaces('a'), {}],
    ['cannot be trusted here', 'can', {}, { trust_eligible: true }],
    ['came with a token', 'came with a console code', {}, { mode: 'reverse' }],
  ])('does not move when the first %s and the newer %s', async (_a, _b, first, newer) => {
    act(() => api.answer([request(first)]))
    const user = userEvent.setup()
    render(<EnrollmentTokensPanel />)
    await user.click(screen.getByRole('button', { name: 'Review' }))
    const dialog = await screen.findByRole('dialog')
    act(() => api.answer([{ ...repeated(), ...newer }]))
    expect(within(dialog).queryByRole('radio', { name: '640, maple, cobalt, harbor' })).toBeNull()
    expect(within(dialog).queryByText(NOTE)).toBeNull()
  })

  // Current browsers answer scrollIntoView with a promise. An effect that
  // returns it hands React a clean-up that is not a function.
  it('leaves without an error where scrolling answers with a promise', async () => {
    const scroll = vi
      .spyOn(Element.prototype, 'scrollIntoView')
      .mockImplementation((() => Promise.resolve()) as unknown as () => void)
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const { user, dialog } = await openAndPick()
      act(() => api.answer([repeated()]))
      expect(await within(dialog).findByText(NOTE)).toBeInTheDocument()
      expect(scroll).toHaveBeenCalled()
      await user.keyboard('{Escape}')
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
      expect(screen.getByTestId('pending-approvals')).toBeInTheDocument()
      expect(logged).not.toHaveBeenCalled()
    } finally {
      scroll.mockRestore()
      logged.mockRestore()
    }
  })
})
