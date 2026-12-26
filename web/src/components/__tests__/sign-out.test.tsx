import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { SignOutDialog } from '@/components/sign-out-dialog'
import { I18nProvider } from '@/context/i18n-provider'
import { sessionEndedMessage } from '@/features/auth/lib/session-ended'
import { SIGN_OUT_ENDPOINT, signOut } from '@/lib/sign-out'

const clearAuth = vi.hoisted(() => vi.fn())
vi.mock('@/stores/auth-store', () => ({
  useAuthStore: (sel: (s: { clearAuth: () => void }) => unknown) => sel({ clearAuth }),
}))

describe('signing out', () => {
  const originalLocation = window.location
  const originalFetch = window.fetch
  const assign = vi.fn()
  beforeEach(() => {
    vi.clearAllMocks()
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...originalLocation, assign },
    })
  })
  afterEach(() => {
    Object.defineProperty(window, 'location', { configurable: true, value: originalLocation })
    window.fetch = originalFetch
  })

  it('opens the sign-in page once the browser is signed out', async () => {
    window.fetch = vi.fn(async () => Response.json({ success: true, confirmed: true }))
    render(<SignOutDialog open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'))
    expect(window.fetch).toHaveBeenCalledWith(
      SIGN_OUT_ENDPOINT,
      expect.objectContaining({ method: 'POST' })
    )
    expect(clearAuth).toHaveBeenCalledTimes(1)
  })

  it('opens the sign-in page with the reason when the API did not confirm it', async () => {
    window.fetch = vi.fn(async () => Response.json({ success: true, confirmed: false }))
    render(<SignOutDialog open onOpenChange={vi.fn()} redirectTo="/login?org=example" />)
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith('/login?org=example&reason=sign_out_unconfirmed')
    )
    expect(clearAuth).toHaveBeenCalledTimes(1)
    expect(sessionEndedMessage('sign_out_unconfirmed')?.fallback).toContain(
      'Signed out on this browser. The server could not confirm it.'
    )
  })

  it('explains it on the sign-in page first when the next page is another one', async () => {
    window.fetch = vi.fn(async () => Response.json({ success: true, confirmed: false }))
    expect(await signOut('/register?returnTo=%2Finvitations')).toBe(true)
    const opened = new URL(String(assign.mock.calls[0][0]), 'https://console.example.com')
    expect(opened.pathname).toBe('/login')
    expect(opened.searchParams.get('reason')).toBe('sign_out_unconfirmed')
    expect(opened.searchParams.get('redirect')).toBe('/register?returnTo=%2Finvitations')
  })

  it('gets a fresh CSRF token when the one of the page is refused', async () => {
    document.cookie = 'csrf_token=old; path=/'
    const sent: (string | null)[] = []
    window.fetch = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      if (url !== SIGN_OUT_ENDPOINT) {
        document.cookie = 'csrf_token=fresh; path=/'
        return new Response(null, { status: 200 })
      }
      const token = new Headers(init?.headers).get('x-csrf-token')
      sent.push(token)
      return token === 'fresh'
        ? Response.json({ success: true, confirmed: true })
        : new Response('', { status: 403 })
    })
    render(<SignOutDialog open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'))
    expect(sent).toEqual(['old', 'fresh'])
    document.cookie = 'csrf_token=; path=/; max-age=0'
  })

  it.each([
    ['is behind a gateway that answers 502', async () => new Response('', { status: 502 })],
    ['does not answer', () => Promise.reject(new TypeError('Failed to fetch'))],
  ])('says "You are still signed in" when the server %s, and tries again', async (_n, answer) => {
    window.fetch = vi.fn(answer)
    render(
      <I18nProvider locale="en">
        <SignOutDialog open onOpenChange={vi.fn()} />
      </I18nProvider>
    )
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByText('You are still signed in')).toBeInTheDocument()
    expect(assign).not.toHaveBeenCalled()
    expect(clearAuth).not.toHaveBeenCalled()
    window.fetch = vi.fn(async () => Response.json({ success: true, confirmed: true }))
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(assign).toHaveBeenCalledWith('/login'))
  })

  // Its id changes with every build. These two clear a session that is over.
  it('no button signs out through a server action', () => {
    const files: string[] = []
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const f = join(dir, entry.name)
        if (entry.isDirectory()) {
          if (entry.name !== '__tests__') walk(f)
        } else if (/\.tsx?$/.test(entry.name) && !/\.test\./.test(entry.name)) {
          if (readFileSync(f, 'utf8').includes('localLogoutAction'))
            files.push(relative(process.cwd(), f))
        }
      }
    }
    walk(join(process.cwd(), 'src'))
    expect(files.sort()).toEqual([
      'src/features/auth/actions/local-auth-actions.ts',
      'src/features/auth/components/two-factor-setup.tsx',
      'src/stores/auth-store.ts',
    ])
  })
})
