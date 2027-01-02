import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

/** Connecting Tenable.sc with one command from the connector dialog. */

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const state = vi.hoisted(() => ({
  canPair: true,
  placement: { platform: { available: true } } as {
    platform: { available: boolean; reason?: string }
  },
  templates: {} as Record<string, unknown>,
  products: [] as { id: string; image: string }[],
  sensors: [] as unknown[],
  expectation: undefined as unknown,
}))
const expectSensor = vi.fn()
const create = vi.fn()

vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useCreateIntegrationApi: () => ({ trigger: create, isMutating: false }),
  useUpdateIntegrationApi: () => ({ trigger: vi.fn(), isMutating: false }),
  useTenableScPlacementApi: () => ({ data: state.placement }),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  useAllSensors: () => ({
    data: { items: state.sensors, stats: { products: state.products } },
    isLoading: false,
  }),
}))
vi.mock('@/lib/api/sensor-pairing-hooks', () => ({
  createPairingExpectation: (...a: unknown[]) => expectSensor(...a),
  usePairingExpectation: (id: string | null) => ({
    data: id ? state.expectation : undefined,
    error: undefined,
    mutate: vi.fn(),
  }),
  useSensorInstallTemplates: () => ({ data: state.templates }),
  pairingSettled: () => false,
}))
vi.mock('@/lib/permissions', () => ({
  Permission: { SensorsPair: 'sensors:pair' },
  useHasPermission: () => state.canPair,
}))
vi.mock('@/features/sensors/components/sensor-pairing-steps', () => ({
  PairingReview: (p: { preset?: unknown; onApproved: (v: unknown) => void }) => (
    <button type="button" onClick={() => p.onApproved({ status: 'approved', sensor_id: 's9' })}>
      approve {JSON.stringify(p.preset)}
    </button>
  ),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
const copy = vi.fn(async (_value: string) => true)
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: (v: string) => copy(v) }))

import viScope from '@/lib/i18n/dictionaries/vi/scope.json'
import viWords from '@/lib/i18n/dictionaries/vi/tenableSc.json'
import { TenableConnectorDialog } from '../tenable-connector-dialog'

const IMAGE = 'ghcr.io/openctemio/connector-tenable:v0.4.0@sha256:abc'
const inTenMinutes = () => new Date(Date.now() + 10 * 60_000).toISOString()
const pending = (over: Record<string, unknown> = {}) => ({
  id: 'p1',
  code: 'K7QM-4ZTD',
  mode: 'reverse',
  status: 'expecting',
  expires_at: inTenMinutes(),
  ...over,
})

const open = () => render(<TenableConnectorDialog open onOpenChange={vi.fn()} onSaved={vi.fn()} />)
const getCommand = () => screen.getByRole('button', { name: 'Get command' })
const command = () => screen.getByTestId('tsc-install-command').textContent ?? ''

beforeEach(() => {
  vi.clearAllMocks()
  state.canPair = true
  state.placement = { platform: { available: true } }
  state.templates = { api_url: 'https://openctem.example.com' }
  state.products = [{ id: 'openctemio-connector-tenable', image: IMAGE }]
  state.sensors = []
  state.expectation = undefined
  expectSensor.mockImplementation(async () => pending())
})

describe('install command', () => {
  it('is complete: code, platform address, version, no placeholder', async () => {
    const user = userEvent.setup()
    open()
    expect(screen.queryByTestId('tsc-install-command')).toBeNull()
    await user.click(getCommand())
    expect(expectSensor).toHaveBeenCalledWith({
      name: 'Tenable.sc',
      grant_profile: 'scan-connector:tenable_sc',
    })
    await waitFor(() => expect(command()).toContain('SENSOR_PAIRING_CODE=K7QM-4ZTD'))
    expect(command()).toContain('SENSOR_API_URL=https://openctem.example.com')
    expect(command()).toContain(IMAGE)
    expect(command()).not.toMatch(/[<>]/)
    expect(command()).not.toContain('SENSOR_CA_SHA256')
    expect(screen.getByText(/Expires in (10:00|9:5\d)/)).toBeInTheDocument()
  })

  it('wraps the command and copies it whole', async () => {
    const user = userEvent.setup()
    open()
    await user.click(getCommand())
    const block = await waitFor(() => screen.getByTestId('tsc-install-command'))
    expect(block.querySelector('pre')).toHaveAttribute('data-wrap')
    await user.click(screen.getByRole('button', { name: 'Copy Command' }))
    expect(copy).toHaveBeenCalledWith(block.querySelector('pre')?.textContent)
  })

  it('says in one short sentence where it runs and where the keys stay', () => {
    open()
    expect(screen.getByRole('dialog')).toHaveAccessibleDescription(
      'The connector runs next to your Tenable.sc; its API keys stay on that machine.'
    )
  })

  it('uses one Vietnamese name for the connector', () => {
    // The dialog also shows the scope words about what a connector syncs.
    const shown = Object.entries({ ...viScope, ...viWords }).filter(
      ([key]) => key.startsWith('tenableSc.') || key.startsWith('scope.connector.')
    )
    expect(shown.filter(([, w]) => /trình kết nối/i.test(w))).toEqual([])
  })

  it('pins a private certificate authority', async () => {
    state.templates = { api_url: 'https://openctem.example.com', platform_ca: { pin: 'aa,bb' } }
    const user = userEvent.setup()
    open()
    await user.click(getCommand())
    await waitFor(() => expect(command()).toContain('SENSOR_CA_SHA256=aa,bb'))
  })

  it.each([
    ['the platform address', () => (state.templates = {})],
    ['the connector version', () => (state.products = [])],
    [
      'the CA fingerprint',
      () =>
        (state.templates = { api_url: 'https://openctem.example.com', platform_ca: { pin: '' } }),
    ],
  ])('names what is missing (%s) and offers no command', (what, arrange) => {
    arrange()
    open()
    expect(screen.getByText(new RegExp(`missing: ${what}`))).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Get command' })).toBeNull()
    expect(screen.queryByTestId('tsc-install-command')).toBeNull()
  })

  it('offers a new code once the code expired', async () => {
    expectSensor.mockImplementationOnce(async () =>
      pending({ expires_at: new Date(Date.now() - 1000).toISOString() })
    )
    const user = userEvent.setup()
    open()
    await user.click(getCommand())
    const renew = await screen.findByRole('button', { name: 'Get new code' })
    expect(screen.queryByTestId('tsc-install-command')).toBeNull()
    await user.click(renew)
    expect(expectSensor).toHaveBeenCalledTimes(2)
    await waitFor(() => expect(command()).toContain('SENSOR_PAIRING_CODE='))
  })

  it('creates no code without the permission to add sensors', () => {
    state.canPair = false
    open()
    expect(screen.getByText(/Ask someone who manages sensors/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Get command' })).toBeNull()
    expect(expectSensor).not.toHaveBeenCalled()
  })

  it('approves inside the dialog with the connector profile and selects the sensor', async () => {
    state.sensors = [{ id: 's9', name: 'tenable-box', status: 'active' }]
    state.expectation = pending({ status: 'pending', sas: '1 a b c' })
    const user = userEvent.setup()
    open()
    await user.click(getCommand())
    const approve = await screen.findByRole('button', { name: /^approve \{/ })
    expect(approve).toHaveTextContent(
      '{"name":"Tenable.sc","profile":"scan-connector","integration":"tenable_sc"}'
    )
    await user.click(approve)
    await waitFor(() =>
      expect(screen.getByRole('combobox', { name: 'Connector sensor' })).toHaveTextContent(
        'tenable-box'
      )
    )
  })
})

describe('"This platform" that cannot be used', () => {
  it.each([
    ['not_installed', 'Ask the platform administrator to turn it on'],
    ['not_enrolled', 'Ask the platform administrator to run'],
    ['not_offered', 'Ask the platform administrator to choose it in the admin console'],
  ])('is disabled and says what to do (%s)', (reason, text) => {
    state.placement = { platform: { available: false, reason } }
    open()
    expect(screen.getByRole('radio', { name: 'This platform' })).toBeDisabled()
    expect(screen.getByText(new RegExp(text))).toBeInTheDocument()
  })

  it('stays usable when the connector is only offline', async () => {
    state.placement = { platform: { available: false, reason: 'offline' } }
    const user = userEvent.setup()
    open()
    const radio = screen.getByRole('radio', { name: 'This platform' })
    expect(radio).toBeEnabled()
    await user.click(radio)
    expect(screen.getByText(/You can still save/)).toBeInTheDocument()
    await user.type(screen.getByLabelText(/Tenable.sc address/), 'https://tenable.example.com')
    await user.type(screen.getByLabelText(/Access key/), 'AK')
    await user.type(screen.getByLabelText(/Secret key/), 'SK')
    await user.type(screen.getByLabelText(/^Repositories/), '1')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1))
  })
})
