/** The code page lets a person pick the organization before the code is sent. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'

import { DeviceCodeView } from '../components/device-code-view'

// jsdom has no layout; the list asks to scroll its active row into view.
Element.prototype.scrollIntoView = vi.fn()

const REQUEST_ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'

const acme = { id: 't1', slug: 'acme', name: 'Acme', role: 'member' }
const nova = { id: 't2', slug: 'nova', name: 'Nova', role: 'member' }
const tenant = {
  currentTenant: acme,
  tenants: [acme, nova],
  loadTenants: vi.fn(),
  switchTeam: vi.fn(),
  isSwitching: false,
}
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => tenant }))
const push = vi.fn()
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))
const signOutOrSay = vi.fn()
vi.mock('@/lib/sign-out', () => ({ signOutOrSay: (to: string) => signOutOrSay(to) }))

const fetchFn = vi.fn()

beforeEach(() => {
  tenant.currentTenant = acme
  tenant.tenants = [acme, nova]
  tenant.switchTeam.mockReset()
  tenant.switchTeam.mockImplementation(async (id: string) => {
    tenant.currentTenant = id === 't2' ? nova : acme
  })
  tenant.loadTenants.mockReset()
  signOutOrSay.mockReset()
  push.mockReset()
  fetchFn.mockReset()
  vi.stubGlobal('fetch', fetchFn)
})
afterEach(() => vi.unstubAllGlobals())

const show = () =>
  render(
    <I18nProvider locale="en">
      <DeviceCodeView />
    </I18nProvider>
  )

const choose = (name: RegExp) => {
  fireEvent.click(screen.getByRole('button', { name: 'Organization' }))
  fireEvent.click(screen.getByRole('option', { name }))
}

const send = () => {
  fireEvent.change(screen.getByLabelText('Code'), { target: { value: 'BCDFGHJK' } })
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
}

describe('the organization on the code page', () => {
  it('switches to the chosen organization before any code is sent', async () => {
    show()
    expect(tenant.loadTenants).toHaveBeenCalled()
    choose(/Nova/)
    await waitFor(() =>
      expect(tenant.switchTeam).toHaveBeenCalledWith('t2', { keepLocation: true })
    )
    expect(fetchFn).not.toHaveBeenCalled()
  })

  it('has no chooser with one organization', () => {
    tenant.tenants = [acme]
    show()
    expect(screen.queryByRole('button', { name: 'Organization' })).not.toBeInTheDocument()
    expect(screen.getByText('It will connect to Acme, as you.')).toBeInTheDocument()
  })

  it('says why an organization would not open and does not take the code for another', async () => {
    tenant.switchTeam.mockRejectedValue(
      Object.assign(new Error('refused'), { code: 'SSO_REQUIRED' })
    )
    show()
    choose(/Nova/)
    expect(await screen.findByText('Nova needs you to sign in through it')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Continue' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(signOutOrSay).toHaveBeenCalledWith(
      `/login?org=nova&returnTo=${encodeURIComponent('/oauth/device')}`
    )
    expect(fetchFn).not.toHaveBeenCalled()
  })

  it('lets another organization be chosen when this one forbids the code', async () => {
    fetchFn.mockResolvedValueOnce(new Response(JSON.stringify({ message: 'no' }), { status: 403 }))
    fetchFn.mockResolvedValue(
      new Response(JSON.stringify({ request_id: REQUEST_ID }), { status: 200 })
    )
    show()
    send()
    expect(await screen.findByRole('alert')).toHaveTextContent(/does not let a terminal connect/)
    choose(/Nova/)
    // The refusal was the other organization's: it is not said about this one.
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
    // The code stays typed.
    expect(screen.getByLabelText('Code')).toHaveValue('BCDF-GHJK')
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(push).toHaveBeenCalledWith(`/oauth/consent?request=${REQUEST_ID}`))
  })
})
