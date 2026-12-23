import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.releasePointerCapture ??= () => {}

const COMMAND =
  'docker run --rm ghcr.io/openctemio/sensor:v0.45.0@sha256:ab install https://ctem.example.test --join acme.AbC | sh'

const api = vi.hoisted(() => ({
  templates: {} as Record<string, unknown>,
  expectation: vi.fn(),
  lookup: vi.fn(),
  approve: vi.fn(),
  sensor: undefined as unknown,
}))

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 'org-1', slug: 'acme', name: 'Acme', role: 'owner' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: { data: [] } }) }))
vi.mock('@/lib/api/sensor-hooks', () => ({
  invalidateSensorsCache: vi.fn(async () => undefined),
  useSensor: (id: string | null) => ({ data: id ? api.sensor : undefined }),
}))
vi.mock('../sensor-readiness', () => ({
  SensorReadinessChecklist: ({ sensorId }: { sensorId: string }) => (
    <div data-testid="readiness">{sensorId}</div>
  ),
}))
vi.mock('@/lib/api/sensor-pairing-hooks', () => ({
  lookupPairing: api.lookup,
  approvePairing: api.approve,
  rejectPairing: vi.fn(),
  createPairingExpectation: api.expectation,
  pairingSettled: () => false,
  usePairingExpectation: () => ({ data: undefined, error: undefined }),
  useSensorInstallTemplates: () => ({ isLoading: false, data: api.templates, mutate: vi.fn() }),
}))

import { AddSensorDialog } from '../add-sensor-dialog'
import { SensorOnboardingPanel } from '../sensor-onboarding-panel'

const view = (over: Record<string, unknown> = {}) => ({
  id: 'p1',
  mode: 'forward',
  status: 'pending',
  sas: '512 · tiger · violet · anchor',
  fingerprint_choices: [
    '108 · apple · river · stone',
    '512 · tiger · violet · anchor',
    '733 · cloud · ember · north',
  ],
  host_facts: { hostname: 'web-gw-1', product: 'openctemio-sensor', sensor_version: 'v0.45.0' },
  organization_id: 'org-1',
  organization_name: 'Acme',
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 9 * 60_000).toISOString(),
  step_up: 'password',
  trust_eligible: false,
  ...over,
})

async function enterCode() {
  await userEvent.click(screen.getByLabelText('Pairing code'))
  await userEvent.keyboard('K7QM4ZTD')
}

describe('Add sensor with one command', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.templates = {
      join: 'acme.AbC',
      command: COMMAND,
      docker: "docker run -d --read-only -e SENSOR_JOIN='acme.AbC' image",
      compose: 'services: {}',
      kubernetes: 'kind: Deployment',
      cli: 'systemctl enable',
    }
    api.sensor = undefined
  })

  it('opens on the command, asks nothing before it and makes no code', () => {
    render(<SensorOnboardingPanel />)
    expect(screen.getByText(COMMAND)).toBeInTheDocument()
    expect(screen.queryByRole('radio')).toBeNull()
    expect(api.expectation).not.toHaveBeenCalled()
    expect(screen.getByLabelText('Pairing code')).toBeInTheDocument()
  })

  it('says that the output runs on the host, and shows every step beside it', async () => {
    render(<SensorOnboardingPanel />)
    await userEvent.click(screen.getByRole('button', { name: 'What this command does' }))
    expect(
      screen.getByText("The command's output runs on the host with your Docker rights.")
    ).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show every step' }))
    expect(screen.getByText(/docker run -d --read-only/)).toBeInTheDocument()
    expect(screen.queryByText(COMMAND)).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Show the one-line command' }))
    expect(screen.getByText(COMMAND)).toBeInTheDocument()
  })

  it('shows every step when the organization turned the short command off', () => {
    delete api.templates.command
    render(<SensorOnboardingPanel />)
    expect(screen.getByText(/docker run -d --read-only/)).toBeInTheDocument()
    expect(screen.queryByText(/\| sh/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Show the one-line command' })).toBeNull()
  })

  it('keeps the other ways folded, with the API key only where it is allowed', async () => {
    const onKey = vi.fn()
    const { unmount } = render(<SensorOnboardingPanel canInstallWithKey onInstallWithKey={onKey} />)
    expect(screen.queryByText(/API key/)).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Other ways to install' }))
    await userEvent.click(screen.getByRole('radio', { name: 'Kubernetes' }))
    expect(screen.getByText('kind: Deployment')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /API key \(old way\)/ }))
    expect(onKey).toHaveBeenCalled()
    unmount()
    render(<SensorOnboardingPanel onInstallWithKey={onKey} />)
    await userEvent.click(screen.getByRole('button', { name: 'Other ways to install' }))
    expect(screen.queryByText(/API key/)).toBeNull()
  })

  it('approves with the fingerprint and the name only, then shows what is left to set up', async () => {
    api.lookup.mockResolvedValue(view())
    api.approve.mockResolvedValue({ sensor_id: 's1', status: 'approved' })
    render(<SensorOnboardingPanel onDone={vi.fn()} />)
    await enterCode()
    // The review replaces the command; the warning comes with it.
    await waitFor(() => expect(screen.queryByText(COMMAND)).toBeNull())
    expect(screen.getByTestId('pairing-phishing-warning')).toBeInTheDocument()
    expect(screen.getByTestId('approval-starts-passive')).toHaveTextContent('passive work only')
    expect(screen.queryByTestId('approval-setup')).toBeNull()
    expect(screen.queryByText('More options')).toBeNull()
    expect(screen.queryByRole('checkbox')).toBeNull()

    await userEvent.click(screen.getByRole('radio', { name: /tiger/ }))
    await userEvent.type(document.querySelector('input[type="password"]')!, 'secret')
    await userEvent.click(screen.getByRole('button', { name: /^Approve/ }))
    await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
    const body = api.approve.mock.calls[0][1]
    expect(body).toMatchObject({ name: 'web-gw-1', type: 'worker', zone_ids: [], code: 'K7QM4ZTD' })
    expect(body.trusted).toBeUndefined()
    expect(body.ranges).toBeUndefined()
    expect(await screen.findByTestId('readiness')).toHaveTextContent('s1')
  })

  it('keeps the buttons of each step in the fixed footer of the dialog', async () => {
    api.lookup.mockResolvedValue(view())
    api.approve.mockResolvedValue({ sensor_id: 's1', status: 'approved' })
    const onOpenChange = vi.fn()
    render(<AddSensorDialog open onOpenChange={onOpenChange} />)
    const footer = () => document.querySelector<HTMLElement>('[data-slot="dialog-footer"]')
    expect(footer()).toBeNull()
    await enterCode()
    await screen.findByRole('radio', { name: /tiger/ })
    expect(within(footer()!).getByRole('button', { name: 'Reject' })).toBeInTheDocument()
    expect(within(footer()!).getByRole('button', { name: /^Approve/ })).toBeDisabled()
    // Outside the form element, still its submit button.
    await userEvent.click(screen.getByRole('radio', { name: /tiger/ }))
    await userEvent.type(document.querySelector('input[type="password"]')!, 'secret')
    await userEvent.click(within(footer()!).getByRole('button', { name: /^Approve/ }))
    await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
    await screen.findByTestId('readiness')
    await userEvent.click(within(footer()!).getByRole('button', { name: 'Done' }))
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('warns about a sensor older than the platform supports', async () => {
    api.lookup.mockResolvedValue(
      view({
        min_sensor_version: 'v0.36.0',
        host_facts: { hostname: 'x', sensor_version: 'v0.30.0' },
      })
    )
    render(<SensorOnboardingPanel />)
    await enterCode()
    expect(await screen.findByTestId('pairing-old-version')).toHaveTextContent('v0.36.0 or later')
  })

  it.each(['openctemio-sensor', undefined])(
    'has no "More options" for the scanning sensor (product %s)',
    async (product) => {
      api.lookup.mockResolvedValue(view({ host_facts: { hostname: 'x', product } }))
      render(<SensorOnboardingPanel />)
      await enterCode()
      expect(await screen.findByTestId('approval-starts-passive')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: /More options/ })).toBeNull()
      expect(screen.queryByTestId('grant-profile')).toBeNull()
    }
  )

  it('offers another product its role under "More options", closed by default', async () => {
    api.lookup.mockResolvedValue(
      view({ host_facts: { hostname: 'x', product: 'openctem-asset-collector' } })
    )
    render(<SensorOnboardingPanel />)
    await enterCode()
    const more = await screen.findByRole('button', { name: /More options/ })
    expect(more).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByTestId('grant-profile')).toBeNull()
    expect(screen.queryByTestId('approval-starts-passive')).toBeNull()
    await userEvent.click(more)
    expect(await screen.findByTestId('grant-profile')).toBeInTheDocument()
  })
})
