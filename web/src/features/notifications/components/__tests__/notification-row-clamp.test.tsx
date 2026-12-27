/**
 * A notice cut to three lines keeps its "Show more" also when its text is
 * short: a list of three hosts is few characters and four lines.
 */
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { UserNotification } from '../../api/use-notification-api'
import { NotificationRow } from '../notification-row'

const notice = {
  id: 'n1',
  notification_type: 'system_alert',
  title: 'Destinations changed',
  body: 'Changed:\n- Webhook 1: example.net\n- Webhook 2: example.org\n- Webhook 3: example.com',
  severity: 'high',
  is_read: true,
  created_at: '2026-12-22T10:00:00Z',
} as unknown as UserNotification

/** Observers as a browser runs them: an element that left the page has no height. */
let observers: { el: Element; run: () => void }[] = []
let fullHeight = 48
const height = (name: 'clientHeight' | 'scrollHeight', value: () => number) =>
  Object.defineProperty(HTMLElement.prototype, name, {
    configurable: true,
    get(this: HTMLElement) {
      return this.isConnected ? value() : 0
    },
  })

describe('NotificationRow with a short text of several lines', () => {
  beforeEach(() => {
    observers = []
    fullHeight = 48
    height('clientHeight', () => 48)
    height('scrollHeight', () => fullHeight)
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(private readonly run: () => void) {}
        observe(el: Element) {
          observers.push({ el, run: this.run })
        }
        unobserve() {}
        disconnect() {
          observers = observers.filter((o) => o.run !== this.run)
        }
      }
    )
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    Reflect.deleteProperty(HTMLElement.prototype, 'clientHeight')
    Reflect.deleteProperty(HTMLElement.prototype, 'scrollHeight')
  })

  it('keeps "Show more" after it appeared, and shows every host with it', async () => {
    render(<NotificationRow notification={notice} onMarkAsRead={vi.fn()} />)
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull()
    // The text wraps: one line no longer fits.
    fullHeight = 64
    act(() => observers.forEach((o) => o.run()))
    // The browser reports the change once more.
    act(() => observers.forEach((o) => o.run()))
    const more = screen.getByRole('button', { name: 'Show more' })
    expect(observers.every((o) => o.el.isConnected)).toBe(true)
    await userEvent.click(more)
    expect(screen.getByRole('button', { name: 'Show less' })).toBeInTheDocument()
    expect(screen.getByText('Webhook 3: example.com')).toBeInTheDocument()
  })
})
