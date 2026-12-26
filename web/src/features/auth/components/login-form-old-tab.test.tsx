import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { installDeploymentSkewGuard, resetDeploymentSkewForTest } from '@/lib/deployment-skew'
import { nextUnknownActionAnswer, nextUnknownActionError } from '@/test/next-old-tab'
import { LoginForm } from './login-form'

vi.mock('../api/use-auth-providers', () => ({
  useAuthProviders: () => ({ data: { social: {} } }),
  useEmailUnavailable: () => false,
}))
vi.mock('@/features/sso/api/use-sso-api', () => ({ useTenantSSOProviders: () => ({}) }))
vi.mock('./turnstile-widget', () => ({ TurnstileWidget: () => null }))
// The action as Next's client runs it: a request, then the answer or the error.
vi.mock('../actions/local-auth-actions', () => ({
  discoverSignInAction: async () => ({ next: 'password', org: '' }),
  loginAction: async () => {
    await window.fetch('/login', { method: 'POST' })
    throw nextUnknownActionError()
  },
}))

const PASSWORD = 'Correct-Horse-9'

describe('signing in from a tab left open during an upgrade', () => {
  const originalFetch = window.fetch
  let restore = () => {}
  beforeEach(() => {
    window.sessionStorage.clear()
    window.localStorage.clear()
    resetDeploymentSkewForTest()
    vi.spyOn(console, 'warn').mockImplementation(() => {})
  })
  afterEach(() => {
    restore()
    window.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it('reloads once, keeps the email, never the password, and says why', async () => {
    const answer = await nextUnknownActionAnswer()
    window.fetch = vi.fn(async () => answer.clone()) as unknown as typeof fetch
    const reload = vi.fn()
    restore = installDeploymentSkewGuard({ reload, delay: (fn) => fn() })
    const address = window.location.href
    const user = userEvent.setup()
    const old = render(<LoginForm redirectTo="/findings" />)
    await user.type(screen.getByLabelText('Email'), 'casey@example.com')
    await user.type(screen.getByLabelText('Password'), PASSWORD)
    await user.click(screen.getByRole('button', { name: /sign in/i }))
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1))

    const kept = JSON.stringify([{ ...window.sessionStorage }, { ...window.localStorage }])
    expect(kept).toContain('casey@example.com')
    expect(kept).not.toContain(PASSWORD)
    expect(window.location.href).toBe(address)
    old.unmount()

    render(<LoginForm redirectTo="/findings" />)
    await waitFor(() => expect(screen.getByLabelText('Email')).toHaveValue('casey@example.com'))
    expect(screen.getByLabelText('Password')).toHaveValue('')
    expect(screen.getByTestId('login-notice')).toHaveTextContent(
      'OpenCTEM was updated. Sign in again.'
    )
    // Read once: nothing of the person is left behind.
    expect(JSON.stringify({ ...window.sessionStorage })).not.toContain('casey@example.com')
  })
})
