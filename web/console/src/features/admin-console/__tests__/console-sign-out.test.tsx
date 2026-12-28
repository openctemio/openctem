import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))
vi.mock('next/navigation', () => ({
  usePathname: () => '/',
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}))

import AdminSignInPage from '@console/app/login/page'
import { AdminConsoleShell } from '../components/admin-console-shell'

const ADMIN = {
  id: 'a1',
  email: 'ops@example.com',
  name: 'Ops',
  role: 'ops_admin',
  factor_enrollment_required: true,
}
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status })
const originalLocation = window.location

describe('signing out of the console', () => {
  const replace = vi.fn()
  let answers: (() => Promise<Response>)[] = []
  let tokens: (string | null)[] = []
  let validates = 0
  beforeEach(() => {
    vi.clearAllMocks()
    answers = []
    tokens = []
    validates = 0
    vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
      if (String(url).endsWith('/auth/validate')) {
        return json({ ...ADMIN, csrf_token: `fresh-${++validates}` })
      }
      if (String(url).endsWith('/auth/logout')) {
        tokens.push(new Headers(init.headers).get('x-csrf-token'))
        return answers.shift()!()
      }
      return json({ authenticators: [] })
    })
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...originalLocation, search: '?reason=sign_out_unconfirmed', replace },
    })
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    Object.defineProperty(window, 'location', { configurable: true, value: originalLocation })
  })

  async function pressSignOut() {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <AdminConsoleShell>page</AdminConsoleShell>
      </SWRConfig>
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))
  }

  it('opens the sign-in page when the API confirmed it', async () => {
    answers = [async () => new Response(null, { status: 204 })]
    await pressSignOut()
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/login'))
  })

  it('says on the sign-in page when the API did not confirm it', async () => {
    answers = [async () => json({ confirmed: false })]
    await pressSignOut()
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/login?reason=sign_out_unconfirmed'))
    render(<AdminSignInPage />)
    expect(await screen.findByTestId('sign-out-unconfirmed')).toHaveTextContent(
      'Signed out on this browser. The server could not confirm it.'
    )
  })

  it('stays and says "You are still signed in" when the request got nowhere, and tries again', async () => {
    answers = [
      () => Promise.reject(new TypeError('Failed to fetch')),
      async () => new Response(null, { status: 204 }),
    ]
    await pressSignOut()
    await waitFor(() => expect(toast.error).toHaveBeenCalledTimes(1))
    const [title, options] = toast.error.mock.calls[0]
    expect(title).toBe('You are still signed in')
    expect(replace).not.toHaveBeenCalled()
    options.action.onClick()
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/login'))
  })

  it('gets a fresh CSRF token when the one of the page is refused', async () => {
    answers = [
      async () => json({ error: { code: 'CSRF_INVALID' } }, 403),
      async () => new Response(null, { status: 204 }),
    ]
    await pressSignOut()
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/login'))
    expect(tokens).toHaveLength(2)
    expect(tokens[1]).toBe(`fresh-${validates}`)
    expect(tokens[1]).not.toBe(tokens[0])
  })
})
