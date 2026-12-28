import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const NOT_LOADED = /The security check could not be loaded/

const script = () =>
  document.head.querySelector<HTMLScriptElement>('script[src*="challenges.cloudflare.com"]')

/** A fresh module per test: it remembers the script it has loaded. */
async function widget() {
  vi.resetModules()
  return (await import('./turnstile-widget')).TurnstileWidget
}

describe('TurnstileWidget', () => {
  beforeEach(() => {
    script()?.remove()
    delete window.turnstile
  })
  afterEach(() => vi.useRealTimers())

  it('says what to do when the check cannot be loaded, and loads it again', async () => {
    const Widget = await widget()
    const onToken = vi.fn()
    render(<Widget siteKey="site" onToken={onToken} failureHint="Or wait 15 minutes." />)
    expect(screen.queryByText(NOT_LOADED)).not.toBeInTheDocument()
    act(() => void script()!.dispatchEvent(new Event('error')))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(NOT_LOADED)
    expect(alert).toHaveTextContent('challenges.cloudflare.com')
    expect(alert).toHaveTextContent('Or wait 15 minutes.')
    // Never a token: the sign-in stays refused.
    expect(onToken.mock.calls.every(([t]) => t === '')).toBe(true)

    const failed = script()
    failed?.remove()
    await userEvent.click(screen.getByRole('button', { name: 'Load the check again' }))
    expect(screen.queryByText(NOT_LOADED)).not.toBeInTheDocument()
    expect(script()).not.toBeNull()
    const renderCheck = vi.fn((_el: HTMLElement, _opts: Record<string, unknown>) => 'w1')
    window.turnstile = { render: renderCheck, reset: vi.fn(), remove: vi.fn() }
    await act(async () => void script()!.dispatchEvent(new Event('load')))
    expect(renderCheck).toHaveBeenCalledTimes(1)
  })

  it('says it when the network never answers', async () => {
    const Widget = await widget()
    vi.useFakeTimers()
    render(<Widget siteKey="site" onToken={vi.fn()} />)
    await act(async () => void vi.advanceTimersByTime(15_000))
    expect(screen.getByRole('alert')).toHaveTextContent(NOT_LOADED)
  })

  it('says it when the check refuses the site key, and stops when it passes', async () => {
    const Widget = await widget()
    let opts: Record<string, (t?: string) => void> = {}
    window.turnstile = {
      render: (_el, o) => {
        opts = o as typeof opts
        return 'w1'
      },
      reset: vi.fn(),
      remove: vi.fn(),
    }
    const onToken = vi.fn()
    render(<Widget siteKey="wrong" onToken={onToken} />)
    await act(async () => {})
    act(() => opts['error-callback']('110200'))
    expect(screen.getByRole('alert')).toHaveTextContent(NOT_LOADED)
    expect(onToken).toHaveBeenLastCalledWith('')
    act(() => opts.callback('token'))
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(onToken).toHaveBeenLastCalledWith('token')
  })
})
