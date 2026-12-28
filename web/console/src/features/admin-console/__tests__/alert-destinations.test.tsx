import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import {
  answerAlertDestination,
  testAlertDestination,
  useAlertDestinations,
} from '../api/use-platform-settings'
import { AlertDestinationsList } from '../components/alert-destinations-list'
import { AlertsUnreachedBanner, AlertsUnreachedMark } from '../components/alerts-unreached-banner'
import { buildAlertAttention } from '../lib/attention'
import type { AlertDestination, AlertDestinations } from '../types'

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  testAlertDestination: vi.fn(),
  answerAlertDestination: vi.fn(),
  useAlertDestinations: vi.fn(),
}))
const page = vi.hoisted(() => ({ path: '/' }))
vi.mock('next/navigation', () => ({ usePathname: () => page.path }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const at = '2026-05-04T09:20:00.123456789Z'
const email: AlertDestination = {
  id: 'email',
  state: 'working',
  set: true,
  recipients: 3,
  last_message: { at, code: 'accepted' },
  ask_seen: false,
}
const webhook: AlertDestination = {
  id: 'webhook',
  state: 'not_confirmed',
  set: true,
  host: 'hooks.example.com',
  last_test: { at, code: 'accepted' },
  ask_seen: true,
}

function row(name: string) {
  return screen.getByText(name).closest('li') as HTMLElement
}

function list(destinations: AlertDestination[], canEdit = true) {
  const onChanged = vi.fn()
  render(
    <AlertDestinationsList destinations={destinations} canEdit={canEdit} onChanged={onChanged} />
  )
  return onChanged
}

beforeEach(() => {
  vi.mocked(testAlertDestination).mockReset()
  vi.mocked(answerAlertDestination).mockReset()
})

describe('Alert destinations', () => {
  it('says where each one goes and how the last message went', () => {
    list([email, { ...webhook, ask_seen: false }])
    expect(row('Email')).toHaveTextContent('All administrators, 3 people.')
    expect(row('Email')).toHaveTextContent(/Last alert .*2026.*: accepted by the mail server\./)
    expect(row('Webhook')).toHaveTextContent('hooks.example.com')
    expect(row('Webhook')).toHaveTextContent(/Last test .*2026.*: answered\./)
    expect(screen.queryByText(/Did you see/)).toBeNull()
  })

  it('names the reason of a broken one and leads to its settings', () => {
    list([
      email,
      {
        ...webhook,
        state: 'broken',
        ask_seen: false,
        broken_since: at,
        last_test: undefined,
        last_message: { at, code: 'rejected', status: 404 },
      },
    ])
    expect(row('Webhook')).toHaveTextContent(
      /Not working since .*: the receiver answered HTTP 404\./
    )
    expect(within(row('Webhook')).getByRole('link', { name: /Edit/ })).toHaveAttribute(
      'href',
      '#alert-webhook'
    )
    expect(within(row('Email')).queryByRole('link', { name: /Edit/ })).toBeNull()
  })

  it('says that nobody saw the test when the receiver itself answered', () => {
    list([{ ...webhook, state: 'broken', ask_seen: false, broken_since: at }])
    expect(row('Webhook')).toHaveTextContent(/nobody saw the test message\./)
  })

  it('offers to set up what is missing', () => {
    list([
      { id: 'email', state: 'off', set: false, ask_seen: false },
      { id: 'webhook', state: 'off', set: false, ask_seen: false },
    ])
    expect(within(row('Email')).getByRole('link', { name: /Set up/ })).toHaveAttribute(
      'href',
      '/system/email'
    )
    expect(screen.queryByRole('button', { name: /Send test/ })).toBeNull()
  })

  it('sends a test and asks whether it was seen', async () => {
    vi.mocked(testAlertDestination).mockResolvedValue(webhook)
    vi.mocked(answerAlertDestination).mockResolvedValue(webhook)
    const onChanged = list([email, webhook])
    await userEvent.click(screen.getByRole('button', { name: 'Send test Email' }))
    expect(testAlertDestination).toHaveBeenCalledWith('email')
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1))

    expect(screen.getByText('Did you see the test message at hooks.example.com?')).toBeVisible()
    await userEvent.click(screen.getByRole('button', { name: 'Not seen' }))
    // The answer names the test it is for, to the last digit.
    expect(answerAlertDestination).toHaveBeenCalledWith('webhook', false, at)
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(2))
  })

  it('only shows the state to somebody who may not change it', () => {
    list([email, webhook], false)
    expect(screen.queryByRole('button')).toBeNull()
    expect(row('Webhook')).toHaveTextContent('hooks.example.com')
  })
})

describe('where the console says that alerts reach nobody', () => {
  const show = (path: string, data?: AlertDestinations) => {
    page.path = path
    vi.mocked(useAlertDestinations).mockReturnValue({ data } as ReturnType<
      typeof useAlertDestinations
    >)
    render(
      <>
        <AlertsUnreachedBanner />
        <AlertsUnreachedMark />
      </>
    )
  }
  const nobody = { reached: false, destinations: [] }

  it('is one line on the Alerts page that opens to the explanation, not an alarm', () => {
    show('/system/alerts', nobody)
    const line = screen.getByTestId('alerts-unreached-banner')
    expect(line).not.toHaveAttribute('open')
    expect(line).toHaveTextContent('Alerts reach nobody')
    expect(line).toHaveTextContent(/off or not working/)
    expect(screen.queryByRole('alert')).toBeNull()
    // No link to the page one is already on, and no mark beside it.
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('is a small mark in the header of the other pages', () => {
    show('/organizations', nobody)
    expect(screen.queryByTestId('alerts-unreached-banner')).toBeNull()
    const mark = screen.getByRole('link', { name: 'Alerts reach nobody' })
    expect(mark).toHaveAttribute('href', '/system/alerts')
    expect(mark).toHaveAttribute('title', 'Alerts reach nobody')
  })

  it('is an item of the attention list on Overview', () => {
    show('/', nobody)
    expect(screen.queryByTestId('alerts-unreached-banner')).toBeNull()
    expect(screen.queryByTestId('alerts-unreached-mark')).toBeNull()
    expect(buildAlertAttention(nobody)).toMatchObject([
      { id: 'alerts-unreached', href: '/system/alerts' },
    ])
  })

  it('is not said when one works or the answer is not known', () => {
    show('/organizations', { reached: true, destinations: [email] })
    show('/system/alerts', undefined)
    expect(screen.queryByTestId('alerts-unreached-mark')).toBeNull()
    expect(screen.queryByTestId('alerts-unreached-banner')).toBeNull()
    expect(buildAlertAttention({ reached: true })).toEqual([])
    expect(buildAlertAttention(undefined)).toEqual([])
  })
})
