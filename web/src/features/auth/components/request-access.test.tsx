import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { renderTypedEarly, typeInto } from '@/test/__tests__/typed-early'
import { en, vi as vi_ } from '@/lib/i18n/dictionaries'
import { PUBLIC_ROUTES } from '@/lib/middleware/config'
import {
  confirmAccessRequestAction,
  submitAccessRequestAction,
} from '../actions/local-auth-actions'
import { RequestAccessConfirm } from './request-access-confirm'
import { RequestAccessForm } from './request-access-form'
import { SIGNUP_NOT_AVAILABLE } from '../lib/signup-outcome'

const providers = vi.hoisted(() => ({
  current: undefined as
    | { request_access?: boolean; registration_enabled?: boolean; email_delivery?: boolean }
    | undefined,
}))
vi.mock('../api/use-auth-providers', () => ({
  useAuthProviders: () => ({ data: providers.current }),
  useEmailUnavailable: () => providers.current?.email_delivery === false,
}))

vi.mock('../actions/local-auth-actions', () => ({
  submitAccessRequestAction: vi.fn(),
  confirmAccessRequestAction: vi.fn(),
}))

describe('request access', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    providers.current = undefined
  })

  it('says up front that this installation takes sign-ups, before any typing', () => {
    providers.current = { request_access: false, registration_enabled: true }
    render(<RequestAccessForm />)
    expect(screen.getByRole('heading', { name: 'Sign up instead' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Sign up' })).toHaveAttribute('href', '/register')
    // No form to fill in for nothing.
    expect(screen.queryByLabelText(/company/i)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /send request/i })).not.toBeInTheDocument()
  })

  it('says up front when neither requests nor sign-ups are taken', () => {
    providers.current = { request_access: false, registration_enabled: false }
    render(<RequestAccessForm />)
    expect(screen.getByRole('heading', { name: 'Requests are not accepted' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Sign up' })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: /back to sign in/i })).toBeInTheDocument()
  })

  it('shows the form when requests are taken', () => {
    providers.current = { request_access: true, registration_enabled: false }
    render(<RequestAccessForm />)
    expect(screen.getByLabelText(/company/i)).toBeInTheDocument()
  })

  it('promises no email on a server that cannot send any', async () => {
    providers.current = { request_access: true, email_delivery: false }
    vi.mocked(submitAccessRequestAction).mockResolvedValue({ success: true, data: null })
    render(<RequestAccessForm />)
    await userEvent.type(screen.getByLabelText(/company/i), 'Example')
    await userEvent.type(screen.getByLabelText(/email/i), 'ana@example.com')
    await userEvent.click(screen.getByRole('button', { name: /send request/i }))
    expect(await screen.findByText(/cannot send email/)).toBeInTheDocument()
    expect(screen.queryByText(/you will get an email/)).toBeNull()
  })

  it('keeps and sends what was typed before the page was live', async () => {
    providers.current = { request_access: true, registration_enabled: false }
    vi.mocked(submitAccessRequestAction).mockResolvedValue({ success: true, data: null })
    renderTypedEarly(<RequestAccessForm />, (page) => {
      typeInto(page, '#ra-company', 'Example')
      typeInto(page, '#ra-email', 'ana@example.com')
      typeInto(page, '#ra-note', 'Ten people')
    })
    await userEvent.click(screen.getByRole('button', { name: /send request/i }))
    await waitFor(() => expect(submitAccessRequestAction).toHaveBeenCalledTimes(1))
    const sent = JSON.stringify(vi.mocked(submitAccessRequestAction).mock.calls[0])
    for (const typed of ['Example', 'ana@example.com', 'Ten people']) expect(sent).toContain(typed)
  })

  it('has en and vi text and opens without a session', () => {
    const keys = Object.keys(en).filter((k) => k.startsWith('auth.requestAccess.'))
    expect(keys.length).toBeGreaterThan(5)
    for (const key of keys) expect((vi_ as Record<string, string>)[key], key).toBeTruthy()
    expect(PUBLIC_ROUTES).toContain('/request-access')
  })

  it('sends the form and shows the same thanks whatever happens', async () => {
    vi.mocked(submitAccessRequestAction).mockResolvedValue({
      success: true,
      data: null,
      message: 'x',
    })
    const user = userEvent.setup()
    render(<RequestAccessForm />)
    const send = screen.getByRole('button', { name: /send request/i })
    expect(send).toBeEnabled()
    await user.click(send)
    expect(await screen.findByText(/enter your company name/i)).toBeInTheDocument()
    expect(submitAccessRequestAction).not.toHaveBeenCalled()
    await user.type(screen.getByLabelText(/company/i), 'Acme')
    await user.type(screen.getByLabelText(/work email/i), 'owner@acme.com')
    await user.click(send)
    await waitFor(() =>
      expect(submitAccessRequestAction).toHaveBeenCalledWith({
        company: 'Acme',
        email: 'owner@acme.com',
        note: '',
      })
    )
    expect(await screen.findByText(/if your request is approved/i)).toBeInTheDocument()
  })

  it('says when requests are closed', async () => {
    vi.mocked(submitAccessRequestAction).mockResolvedValue({
      success: false,
      error: 'no',
      code: SIGNUP_NOT_AVAILABLE,
    })
    const user = userEvent.setup()
    render(<RequestAccessForm />)
    await user.type(screen.getByLabelText(/company/i), 'Acme')
    await user.type(screen.getByLabelText(/work email/i), 'owner@acme.com')
    await user.click(screen.getByRole('button', { name: /send request/i }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/not accepted/i)
  })

  it('confirms with the token from the fragment and clears it from the address bar', async () => {
    window.history.replaceState(null, '', '/request-access/confirm#token=abc123')
    vi.mocked(confirmAccessRequestAction).mockResolvedValue({
      success: true,
      data: null,
      message: 'ok',
    })
    render(<RequestAccessConfirm />)
    await waitFor(() => expect(confirmAccessRequestAction).toHaveBeenCalledWith('abc123'))
    expect(window.location.hash).toBe('')
    expect(await screen.findByText(/confirmed and waits/i)).toBeInTheDocument()
  })

  it('a link without a token fails without calling the API', async () => {
    window.history.replaceState(null, '', '/request-access/confirm')
    render(<RequestAccessConfirm />)
    expect(await screen.findByText(/confirmation link does not work/i)).toBeInTheDocument()
    expect(confirmAccessRequestAction).not.toHaveBeenCalled()
  })
})
