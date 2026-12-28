import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const endSession = vi.hoisted(() => vi.fn())
const signInAgain = vi.hoisted(() => vi.fn())
vi.mock('@/stores/auth-store', async (orig) => ({
  ...(await orig<typeof import('@/stores/auth-store')>()),
  endSessionAndSignIn: endSession,
  signInAgainAtProvider: signInAgain,
}))

import { StepUpDialogHost } from '../step-up-dialog'
import { requestStepUp } from '@/lib/api/step-up'

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

describe('StepUpDialogHost', () => {
  const fetchMock = vi.fn()
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    endSession.mockReset()
    signInAgain.mockReset()
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  function stepUpCalls() {
    return fetchMock.mock.calls.filter(
      ([url, init]) =>
        String(url).endsWith('/api/v1/auth/step-up') && (init as RequestInit)?.method === 'POST'
    )
  }

  it('asks for the password, shows a wrong password, and resolves after the right one', async () => {
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { password?: string }
        return body.password === 'right'
          ? jsonResponse(200, { valid_until: '2026-10-05T20:00:00Z', window_seconds: 600 })
          : jsonResponse(403, { code: 'STEP_UP_FAILED', message: 'Re-authentication failed' })
      }
      return jsonResponse(200, { method: 'password', window_seconds: 600 })
    })
    render(<StepUpDialogHost />)

    let result: Promise<boolean> = Promise.resolve(false)
    act(() => {
      result = requestStepUp()
    })
    const input = await screen.findByLabelText('Password')

    await user.type(input, 'wrong')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect password.')

    await user.type(screen.getByLabelText('Password'), 'right')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))

    await expect(result).resolves.toBe(true)
    expect(stepUpCalls()).toHaveLength(2)
    expect(JSON.parse(String((stepUpCalls()[1][1] as RequestInit).body))).toEqual({
      password: 'right',
    })
  })

  it('says the action continues once the identity is confirmed, whatever the action is', async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { method: 'password', window_seconds: 600 }))
    render(<StepUpDialogHost />)
    let result: Promise<boolean> = Promise.resolve(false)
    act(() => {
      result = requestStepUp()
    })
    expect(await screen.findByText(/continues right away/)).toBeInTheDocument()
    // The old copy claimed every guarded action changes how the organization is secured.
    expect(screen.queryByText(/how your organization is secured/)).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(await result).toBe(false)
  })

  it('asks an authenticator account for a 6-digit code and sends it as totp', async () => {
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? jsonResponse(200, { valid_until: '2026-10-05T20:00:00Z', window_seconds: 600 })
        : jsonResponse(200, { method: 'totp', window_seconds: 600 })
    )
    render(<StepUpDialogHost />)
    let result: Promise<boolean> = Promise.resolve(false)
    act(() => {
      result = requestStepUp()
    })
    const input = await screen.findByLabelText('Code from your authenticator app')
    expect(input).toHaveAttribute('autocomplete', 'one-time-code')
    expect(screen.getByText(/not be asked again for 10 minutes/)).toBeInTheDocument()
    await user.type(input, '12a34')
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled()
    // The sixth digit submits on its own.
    await user.type(input, '56')

    await expect(result).resolves.toBe(true)
    expect(JSON.parse(String((stepUpCalls()[0][1] as RequestInit).body))).toEqual({
      totp: '123456',
    })
  })

  it('a refused code is shown and cleared for the next one', async () => {
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? jsonResponse(403, { code: 'STEP_UP_FAILED', message: 'Re-authentication failed' })
        : jsonResponse(200, { method: 'totp', window_seconds: 600 })
    )
    render(<StepUpDialogHost />)
    act(() => {
      void requestStepUp()
    })
    const input = await screen.findByLabelText('Code from your authenticator app')
    await user.click(input)
    await user.paste('000 000')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      `That code is not valid. Use the current code from the authenticator entry for ${window.location.hostname}.`
    )
    expect(input).toHaveValue('')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
  })

  it('a reused code gets its own message, not "not valid"', async () => {
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? jsonResponse(403, { code: 'STEP_UP_CODE_USED', message: 'already used' })
        : jsonResponse(200, { method: 'totp', window_seconds: 600 })
    )
    render(<StepUpDialogHost />)
    act(() => {
      void requestStepUp()
    })
    const input = await screen.findByLabelText('Code from your authenticator app')
    await user.click(input)
    await user.paste('123456')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('That code was already used. Wait for the next code')
    expect(alert).not.toHaveTextContent('not valid')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
  })

  it('too many attempts gets the rate-limit message', async () => {
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? jsonResponse(429, { code: 'RATE_LIMITED', message: 'Too many requests' })
        : jsonResponse(200, { method: 'totp', window_seconds: 600 })
    )
    render(<StepUpDialogHost />)
    act(() => {
      void requestStepUp()
    })
    const input = await screen.findByLabelText('Code from your authenticator app')
    await user.click(input)
    await user.paste('123456')
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many attempts')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
  })

  it('cancel resolves false', async () => {
    const user = userEvent.setup()
    fetchMock.mockResolvedValue(jsonResponse(200, { method: 'password', window_seconds: 600 }))
    render(<StepUpDialogHost />)
    let result: Promise<boolean> = Promise.resolve(true)
    act(() => {
      result = requestStepUp()
    })
    await screen.findByLabelText('Password')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await expect(result).resolves.toBe(false)
    expect(stepUpCalls()).toHaveLength(0)
  })

  it('an SSO account without an authenticator is sent to sign in again', async () => {
    const user = userEvent.setup()
    fetchMock.mockResolvedValue(jsonResponse(200, { method: 'fresh_sign_in', window_seconds: 600 }))
    render(<StepUpDialogHost />)
    act(() => {
      void requestStepUp()
    })
    await user.click(await screen.findByRole('button', { name: 'Sign in again' }))
    await waitFor(() => expect(signInAgain).toHaveBeenCalledTimes(1))
    // The session stays until the identity provider has confirmed the person.
    expect(endSession).not.toHaveBeenCalled()
    expect(stepUpCalls()).toHaveLength(0)
  })
})
