/**
 * The same one confirmation with a security key: the key dialog names the
 * unlock and the action, the key options carry what the key confirms (the hash
 * of the dialog's value, never the value), and the action is sent with the
 * value itself.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { adminElevate } from '../api/use-admin-session'
import { setOrganizationSuspended } from '../api/use-admin-organizations'
import { AdminStepUpPrompt } from '../components/admin-step-up-prompt'
import { confirmNonceHash, newConfirmNonce } from '../lib/confirm-nonce'

vi.mock('../lib/webauthn', async (orig) => ({
  ...(await orig<typeof import('../lib/webauthn')>()),
  isWebAuthnSupported: () => true,
  getAssertion: vi.fn(async () => ({ id: 'cred' })),
}))

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
const fetchMock = vi.fn()
let keyConfirmed = false

beforeEach(() => {
  keyConfirmed = false
  fetchMock.mockReset()
  fetchMock.mockImplementation(async (url: string) => {
    if (url.endsWith('/auth/elevate'))
      return keyConfirmed
        ? json({ role: 'operator', elevated_until: '2027-01-01T00:00:00Z' })
        : json({ code: 'ADMIN_STEP_UP_REQUIRED', details: { action: 'console.elevate' } }, 401)
    if (url.endsWith('/auth/step-up/webauthn/options')) return json({ publicKey: {} })
    if (url.endsWith('/auth/step-up/webauthn')) {
      keyConfirmed = true
      return new Response(null, { status: 204 })
    }
    if (url.endsWith('/auth/factors'))
      return json({ webauthn_enabled: true, totp_allowed: false, authenticators: [{ id: 'k1' }] })
    return json({ status: 'suspended' })
  })
  vi.stubGlobal('fetch', fetchMock)
})

const bodyOf = (path: string) =>
  fetchMock.mock.calls
    .filter(([url]) => (url as string).endsWith(path))
    .map(([, init]) => JSON.parse((init as RequestInit).body as string))
const headersOf = (path: string) =>
  fetchMock.mock.calls.find(([url]) => (url as string).endsWith(path))![1].headers as Record<
    string,
    string
  >

describe('unlock with a security key', () => {
  it('confirms the named action and sends it with the dialog value', async () => {
    const user = userEvent.setup()
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <AdminStepUpPrompt />
      </SWRConfig>
    )
    const nonce = newConfirmNonce()
    const unlocking = adminElevate(
      'operator',
      30,
      'Abuse report 12: phishing pages',
      '',
      { action: 'organization.suspend', target: 'o1', nonce },
      'Suspend Acme'
    )
    expect(
      await screen.findByText(
        'Unlocks editing for 30 minutes and confirms one action: Suspend Acme.'
      )
    ).toBeInTheDocument()
    expect(screen.queryByText(/next five minutes/)).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Use security key or passkey' }))
    await unlocking

    const hash = await confirmNonceHash(nonce)
    expect(hash).toMatch(/^[0-9a-f]{64}$/)
    expect(bodyOf('/auth/step-up/webauthn/options')).toEqual([
      {
        action: 'console.elevate',
        confirm: { action: 'organization.suspend', target: 'o1', nonce_hash: hash },
      },
    ])
    const elevations = bodyOf('/auth/elevate')
    expect(elevations).toHaveLength(2)
    expect(elevations[1].confirm).toEqual({
      action: 'organization.suspend',
      target: 'o1',
      nonce,
    })

    await setOrganizationSuspended('o1', true, 'Abuse report 12: phishing pages', nonce)
    await waitFor(() => expect(headersOf('/suspend')['X-Admin-Confirm']).toBe(nonce))
  })
})
