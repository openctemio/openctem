import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

/** "This platform" in the Tenable.sc connector dialog (no connector to install). */

const state = vi.hoisted(() => ({
  placement: { platform: { available: true } } as {
    platform: { available: boolean; reason?: string }
  },
}))
const create = vi.fn()
const update = vi.fn()
const toastError = vi.fn()

vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useCreateIntegrationApi: () => ({ trigger: create, isMutating: false }),
  useUpdateIntegrationApi: () => ({ trigger: update, isMutating: false }),
  useTenableScPlacementApi: () => ({ data: state.placement }),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  useAllSensors: () => ({ data: { items: [] }, isLoading: false }),
}))
// The install panel has its own tests: here the person may not pair a sensor.
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  useHasPermission: () => false,
}))
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: (...a: unknown[]) => toastError(...a) },
}))

import { TenableConnectorDialog } from '../tenable-connector-dialog'
import type { Integration } from '@/features/integrations/types/integration.types'

function open(integration?: Integration) {
  const onSaved = vi.fn()
  render(
    <TenableConnectorDialog
      open
      onOpenChange={vi.fn()}
      integration={integration}
      onSaved={onSaved}
    />
  )
  return onSaved
}

const platformRadio = () => screen.getByRole('radio', { name: /This platform/ })

async function choosePlatform(user: ReturnType<typeof userEvent.setup>) {
  await user.click(platformRadio())
}

beforeEach(() => {
  vi.clearAllMocks()
  state.placement = { platform: { available: true } }
})

describe('Tenable.sc dialog, "This platform"', () => {
  it.each([
    ['not_installed', 'Not installed. Ask the platform administrator'],
    ['not_enrolled', 'Installed but not connected yet.'],
    ['not_offered', 'Not turned on for your organization'],
  ])('disables the option and says why (%s)', (reason, text) => {
    state.placement = { platform: { available: false, reason } }
    open()
    expect(platformRadio()).toBeDisabled()
    expect(screen.getByText(new RegExp(text))).toBeInTheDocument()
  })

  it('keeps an offline platform selectable and says the sync waits', async () => {
    state.placement = { platform: { available: false, reason: 'offline' } }
    const user = userEvent.setup()
    open()
    expect(platformRadio()).toBeEnabled()
    await choosePlatform(user)
    expect(screen.getByText(/You can still save/)).toBeInTheDocument()
  })

  it('names the two places in a few words and puts the detail in the hint', () => {
    open()
    expect(screen.getByRole('radio', { name: 'My own connector' })).toBeChecked()
    expect(screen.getByRole('radio', { name: 'This platform' })).toBeInTheDocument()
    expect(screen.getByText(/A sensor you run next to Tenable.sc/)).toBeInTheDocument()
  })

  it('keeps the sensor flow by default', () => {
    open()
    expect(screen.getByLabelText(/Instance name/)).toBeInTheDocument()
    expect(screen.queryByTestId('tsc-platform-fields')).toBeNull()
  })

  it('creates with placement platform, the address, the keys and the repositories, no sensor', async () => {
    const user = userEvent.setup()
    const onSaved = open()
    await choosePlatform(user)
    expect(screen.queryByLabelText(/Instance name/)).toBeNull()
    await user.type(screen.getByLabelText(/Tenable.sc address/), 'https://tsc.internal:8443')
    await user.type(screen.getByLabelText(/Access key/), 'AK')
    await user.type(screen.getByLabelText(/Secret key/), 'SK')
    await user.type(screen.getByLabelText(/Repositories/), '1, 2')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1))
    const body = create.mock.calls[0][0]
    expect(body.base_url).toBe('https://tsc.internal:8443')
    expect(JSON.parse(body.credentials)).toEqual({ access_key: 'AK', secret_key: 'SK' })
    expect(body.config).toMatchObject({
      engine: 'tenable_sc',
      placement: 'platform',
      repositories: [1, 2],
      allow_scans: false,
    })
    expect(body.config).not.toHaveProperty('sensor_id')
    expect(body.config).not.toHaveProperty('instance')
    expect(onSaved).toHaveBeenCalled()
  })

  it('refuses a missing repository, a non-https address and missing keys', async () => {
    const user = userEvent.setup()
    open()
    await choosePlatform(user)
    await user.type(screen.getByLabelText(/Tenable.sc address/), 'http://tsc')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(toastError).toHaveBeenLastCalledWith(expect.stringContaining('https://host'))
    await user.clear(screen.getByLabelText(/Tenable.sc address/))
    await user.type(screen.getByLabelText(/Tenable.sc address/), 'https://tsc')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(toastError).toHaveBeenLastCalledWith(expect.stringContaining('access key'))
    await user.type(screen.getByLabelText(/Access key/), 'AK')
    await user.type(screen.getByLabelText(/Secret key/), 'SK')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(toastError).toHaveBeenLastCalledWith(expect.stringContaining('repository'))
    expect(create).not.toHaveBeenCalled()
  })

  it('blocks allowing scans without policies and repositories', async () => {
    const user = userEvent.setup()
    open()
    await choosePlatform(user)
    await user.type(screen.getByLabelText(/Tenable.sc address/), 'https://tsc')
    await user.type(screen.getByLabelText(/Access key/), 'AK')
    await user.type(screen.getByLabelText(/Secret key/), 'SK')
    await user.type(screen.getByLabelText(/^Repositories/), '1')
    await user.click(screen.getByRole('button', { name: 'More options' }))
    await user.click(screen.getByRole('switch', { name: /Allow scans/ }))
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(toastError).toHaveBeenLastCalledWith(expect.stringContaining('scan policy'))
    expect(create).not.toHaveBeenCalled()
  })

  it('editing keeps the placement, shows the keys hint and sends no credentials without new keys', async () => {
    const user = userEvent.setup()
    open({
      id: 'i1',
      name: 'Tenable.sc',
      provider: 'tenable',
      category: 'security',
      status: 'connected',
      auth_type: 'api_key',
      base_url: 'https://tsc.internal',
      config: {
        engine: 'tenable_sc',
        execution_mode: 'sensor',
        placement: 'platform',
        repositories: [3],
      },
    } as unknown as Integration)
    expect(screen.queryByTestId('tsc-placement')).toBeNull()
    expect(screen.getByTestId('tsc-keys-stored')).toHaveTextContent('Keys are stored.')
    expect(screen.getByLabelText(/Access key/)).toHaveValue('')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    const body = update.mock.calls[0][0]
    expect(body.credentials).toBeUndefined()
    expect(body.base_url).toBe('https://tsc.internal')
    expect(body.config).toMatchObject({ placement: 'platform', repositories: [3] })
  })

  it('keeps the typed keys when saving fails', async () => {
    create.mockRejectedValue(new Error('refused'))
    const user = userEvent.setup()
    open()
    await choosePlatform(user)
    await user.type(screen.getByLabelText(/Tenable.sc address/), 'https://tenable.example.com')
    await user.type(screen.getByLabelText(/Access key/), 'access-1')
    await user.type(screen.getByLabelText(/Secret key/), 'secret-1')
    await user.type(screen.getByLabelText(/^Repositories/), '1')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    await waitFor(() => expect(toastError).toHaveBeenCalled())
    expect(screen.getByLabelText(/Access key/)).toHaveValue('access-1')
    expect(screen.getByLabelText(/Secret key/)).toHaveValue('secret-1')
  })
})
