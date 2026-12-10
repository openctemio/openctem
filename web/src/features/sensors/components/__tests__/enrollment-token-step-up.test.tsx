import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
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

vi.mock('@/lib/permissions', () => ({
  Permission: {
    SensorsPair: 'sensors:pair',
    SensorsApprove: 'sensors:approve',
    SensorsRead: 'sensors:read',
    ScanZonesRead: 'zones:read',
  },
  useHasPermission: () => true,
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: { data: [] } }) }))
vi.mock('@/lib/api/sensor-hooks', () => ({ invalidateSensorsCache: vi.fn() }))
vi.mock('@/lib/api/sensor-enrollment-hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/sensor-enrollment-hooks')>()),
  useEnrollmentTokens: () => ({ data: { items: [] }, isLoading: false }),
  usePendingPairings: () => ({ data: { items: [] } }),
}))

import { StepUpDialogHost } from '@/components/step-up-dialog'
import { EnrollmentTokensPanel } from '../enrollment-tokens-panel'

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

// The one-time token of a create that asked the person to confirm it is them
// reaches the dialog: the retried request's answer is the create's answer.
describe('Create token behind the identity confirmation', () => {
  const fetchMock = vi.fn()
  beforeEach(() => vi.stubGlobal('fetch', fetchMock))
  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('shows the token created by the retried request', async () => {
    let creates = 0
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const u = String(url)
      if (u.endsWith('/api/v1/auth/step-up')) {
        return init?.method === 'POST'
          ? json(200, { valid_until: '2026-12-10T20:00:00Z', window_seconds: 600 })
          : json(200, { method: 'totp', window_seconds: 600 })
      }
      if (u.includes('/enrollment-tokens') && init?.method === 'POST') {
        creates++
        return creates === 1
          ? json(403, {
              code: 'STEP_UP_REQUIRED',
              message: 'confirm it is you',
              details: { tier: 'sensitive', mode: 'once_per_window', window_seconds: 600 },
            })
          : json(201, {
              id: 't9',
              name: 'lab',
              token: 'octe_ONLYCOPY',
              token_hint: 'COPY',
              state: 'active',
              max_uses: 10,
              use_count: 0,
              require_approval: false,
              zone_ids: [],
              labels: {},
              allowed_cidrs: [],
              created_at: new Date().toISOString(),
              expires_at: new Date(Date.now() + 86_400_000).toISOString(),
            })
      }
      return json(200, { items: [] })
    })
    const user = userEvent.setup()
    render(
      <>
        <EnrollmentTokensPanel />
        <StepUpDialogHost />
      </>
    )
    await user.click(screen.getByRole('button', { name: 'Create token' }))
    await user.type(screen.getByLabelText('Name'), 'lab')
    const createDialog = screen.getByRole('dialog')
    await user.click(within(createDialog).getByRole('button', { name: 'Create token' }))
    const code = await screen.findByLabelText('Code from your authenticator app')
    await user.type(code, '123456')
    await waitFor(() => expect(creates).toBe(2))
    expect(await screen.findByText('Copy the token now')).toBeInTheDocument()
    expect(screen.getByLabelText('Enrollment token')).toHaveValue('octe_ONLYCOPY')
  }, 30_000)

  it('says why nothing was created when the confirmation is cancelled, next to the buttons', async () => {
    let creates = 0
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const u = String(url)
      if (u.endsWith('/api/v1/auth/step-up'))
        return json(200, { method: 'totp', window_seconds: 600 })
      if (u.includes('/enrollment-tokens') && init?.method === 'POST') {
        creates++
        return json(403, { code: 'STEP_UP_REQUIRED', message: 'confirm it is you', details: {} })
      }
      return json(200, { items: [] })
    })
    const user = userEvent.setup()
    render(
      <>
        <EnrollmentTokensPanel />
        <StepUpDialogHost />
      </>
    )
    await user.click(screen.getByRole('button', { name: 'Create token' }))
    await user.type(screen.getByLabelText('Name'), 'lab')
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Create token' })
    )
    await screen.findByLabelText('Code from your authenticator app')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    const alert = await screen.findByRole('alert')
    // Not inside the scrolling body, where it would be out of view.
    expect(alert.closest('[data-slot="dialog-submit-error"]')).not.toBeNull()
    expect(creates).toBe(1)
    expect(screen.queryByText('Copy the token now')).not.toBeInTheDocument()
  }, 30_000)
})
