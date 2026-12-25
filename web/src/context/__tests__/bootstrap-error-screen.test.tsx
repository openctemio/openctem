/**
 * The bootstrap failure screen: a refused (429) bootstrap reads as a busy
 * server and retries on its own; any other failure reads as unreachable.
 * Both speak the app's language.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import type * as React from 'react'
import { act, render, screen } from '@testing-library/react'

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (key: string, fallback?: string) =>
      key === 'common.bootstrap.busyTitle' ? 'Máy chủ đang bận' : (fallback ?? key),
    locale: 'vi',
  }),
}))

vi.mock('@/features/auth/actions/local-auth-actions', () => ({ localLogoutAction: vi.fn() }))
vi.mock('@/stores/auth-store', () => ({
  useAuthStore: (sel: (s: { clearAuth: () => void }) => unknown) => sel({ clearAuth: vi.fn() }),
}))

const navigate = vi.hoisted(() => vi.fn())
vi.mock('@/lib/session-navigation', () => ({ navigateAfterSessionChange: navigate }))

import {
  BootstrapContext,
  BootstrapGate,
  ConnectionErrorScreen,
  OrganizationSuspendedScreen,
  RATE_LIMIT_RETRY_MS,
} from '../bootstrap-provider'
import { localLogoutAction } from '@/features/auth/actions/local-auth-actions'

afterEach(() => vi.useRealTimers())

describe('ConnectionErrorScreen', () => {
  it('says the server is unreachable and never retries by itself', () => {
    vi.useFakeTimers()
    const onRetry = vi.fn()
    render(<ConnectionErrorScreen retrying={false} onRetry={onRetry} />)
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Can’t reach the server')
    expect(screen.getByRole('main')).toBeInTheDocument()
    act(() => vi.advanceTimersByTime(RATE_LIMIT_RETRY_MS * 2))
    expect(onRetry).not.toHaveBeenCalled()
  })

  it('reads a rate limit as a busy server, in the app language, and retries once after a pause', () => {
    vi.useFakeTimers()
    const onRetry = vi.fn()
    render(<ConnectionErrorScreen retrying={false} onRetry={onRetry} rateLimited />)
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Máy chủ đang bận')
    act(() => vi.advanceTimersByTime(RATE_LIMIT_RETRY_MS - 1))
    expect(onRetry).not.toHaveBeenCalled()
    act(() => vi.advanceTimersByTime(1))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it('does not stack a timer while a retry is running', () => {
    vi.useFakeTimers()
    const onRetry = vi.fn()
    render(<ConnectionErrorScreen retrying onRetry={onRetry} rateLimited />)
    act(() => vi.advanceTimersByTime(RATE_LIMIT_RETRY_MS * 2))
    expect(onRetry).not.toHaveBeenCalled()
  })
})

describe('a suspended organization', () => {
  it('says so and offers sign out, not "can\'t reach the server"', async () => {
    render(<OrganizationSuspendedScreen />)
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Organization suspended')
    expect(
      screen.getByText(
        'This organization is suspended. Ask one of its owners; if you own it, contact support.'
      )
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull()
    screen.getByRole('button', { name: 'Sign out' }).click()
    expect(localLogoutAction).toHaveBeenCalledWith('/login')
  })

  // UX-362, owner rule "account settings always reachable": a person in other
  // organizations is not stuck behind the suspended one.
  it('offers the other organizations and the account settings beside sign out', () => {
    render(<OrganizationSuspendedScreen />)
    expect(screen.getByRole('link', { name: 'Open another organization' })).toHaveAttribute(
      'href',
      '/auth/continue'
    )
    expect(screen.getByRole('link', { name: 'Account settings' })).toHaveAttribute(
      'href',
      '/auth/continue?next=%2Faccount'
    )
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
  })

  it('is what the gate shows for a 403 ORGANIZATION_SUSPENDED answer, and only for it', () => {
    const value = (error: Error) =>
      ({
        data: null,
        isLoading: false,
        error,
        isBootstrapped: true,
        refresh: vi.fn(),
        refreshModules: vi.fn(),
      }) as unknown as React.ContextType<typeof BootstrapContext>
    const suspended = Object.assign(new Error('x'), { code: 'ORGANIZATION_SUSPENDED' })
    const { unmount } = render(
      <BootstrapContext.Provider value={value(suspended)}>
        <BootstrapGate>app</BootstrapGate>
      </BootstrapContext.Provider>
    )
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Organization suspended')
    // A sign-in through the organization's provider ends here: the account
    // space takes over (it offers an owner to cancel a waiting deletion),
    // once, so two answers that disagree never make a loop.
    expect(navigate).toHaveBeenCalledExactlyOnceWith('/auth/continue', { replace: true })
    unmount()
    const again = render(
      <BootstrapContext.Provider value={value(suspended)}>
        <BootstrapGate>app</BootstrapGate>
      </BootstrapContext.Provider>
    )
    expect(navigate).toHaveBeenCalledTimes(1)
    again.unmount()
    render(
      <BootstrapContext.Provider value={value(new Error('down'))}>
        <BootstrapGate>app</BootstrapGate>
      </BootstrapContext.Provider>
    )
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Can’t reach the server')
  })

  it('stays on the screen when the browser keeps nothing: a loop could not be stopped', () => {
    navigate.mockClear()
    const storage = vi.spyOn(window, 'sessionStorage', 'get').mockImplementation(() => {
      throw new Error('blocked')
    })
    render(
      <BootstrapContext.Provider
        value={
          {
            data: null,
            isLoading: false,
            error: Object.assign(new Error('x'), { code: 'ORGANIZATION_SUSPENDED' }),
            isBootstrapped: true,
            refresh: vi.fn(),
            refreshModules: vi.fn(),
          } as unknown as React.ContextType<typeof BootstrapContext>
        }
      >
        <BootstrapGate>app</BootstrapGate>
      </BootstrapContext.Provider>
    )
    storage.mockRestore()
    expect(navigate).not.toHaveBeenCalled()
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Organization suspended')
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Account settings' })).toBeInTheDocument()
  })
})

describe('an organization the person is no longer in', () => {
  it('says so and offers the ways on, never "can\'t reach the server"', () => {
    const error = Object.assign(new Error('x'), {
      code: 'ORGANIZATION_ACCESS_DENIED',
      statusCode: 403,
    })
    render(
      <BootstrapContext.Provider
        value={
          {
            data: null,
            isLoading: false,
            error,
            isBootstrapped: true,
            refresh: vi.fn(),
            refreshModules: vi.fn(),
          } as unknown as React.ContextType<typeof BootstrapContext>
        }
      >
        <BootstrapGate>app</BootstrapGate>
      </BootstrapContext.Provider>
    )
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
      'You lost access to this organization'
    )
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull()
    expect(screen.getByRole('link', { name: 'Open another organization' })).toHaveAttribute(
      'href',
      '/auth/continue'
    )
    expect(screen.getByRole('link', { name: 'Account settings' })).toHaveAttribute(
      'href',
      '/auth/continue?next=%2Faccount'
    )
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
  })
})
