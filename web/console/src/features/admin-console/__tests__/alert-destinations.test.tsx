import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import {
  answerAlertDestination,
  testAlertDestination,
  useAlertDestinations,
} from '../api/use-platform-settings'
import { AlertDestinationsList } from '../components/alert-destinations-list'
import { AlertsUnreachedBanner } from '../components/alerts-unreached-banner'
import type { AlertDestination, AlertDestinations } from '../types'

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  testAlertDestination: vi.fn(),
  answerAlertDestination: vi.fn(),
  useAlertDestinations: vi.fn(),
}))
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

describe('Alerts reach nobody', () => {
  const show = (data?: AlertDestinations) => {
    vi.mocked(useAlertDestinations).mockReturnValue({ data } as ReturnType<
      typeof useAlertDestinations
    >)
    render(<AlertsUnreachedBanner />)
  }

  it('is said on every page while no destination works', () => {
    show({ reached: false, destinations: [] })
    expect(screen.getByRole('alert')).toHaveTextContent('Alerts reach nobody')
    expect(screen.getByRole('link')).toHaveAttribute('href', '/system/alerts')
  })

  it('is not said when one works or the answer is not known', () => {
    show({ reached: true, destinations: [email] })
    show(undefined)
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
