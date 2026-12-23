import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { SessionsCard } from '../sessions-card'
import type { Session } from '../../types/account.types'

vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
)

const revokeSession = vi.fn()
const revokeAllSessions = vi.fn()
vi.mock('../../api/use-sessions', () => ({
  useRevokeSession: () => ({ revokeSession, isRevoking: false }),
  useRevokeAllSessions: () => ({ revokeAllSessions, isRevoking: false }),
}))

const now = new Date().toISOString()
const sessions: Session[] = [
  {
    id: 'other',
    ip_address: '203.0.113.7',
    user_agent:
      'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    created_at: now,
    last_activity_at: now,
    is_current: false,
  },
  {
    id: 'current',
    ip_address: '198.51.100.2',
    user_agent:
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36',
    created_at: now,
    last_activity_at: now,
    is_current: true,
  },
]

describe('SessionsCard', () => {
  beforeEach(() => vi.clearAllMocks())

  it('lists sessions from the API shape, current first', () => {
    render(<SessionsCard sessions={sessions} isLoading={false} onChanged={vi.fn()} />)
    const items = screen.getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('Chrome on macOS')
    expect(items[0]).toHaveTextContent('This device')
    expect(items[1]).toHaveTextContent('Safari on iOS')
    expect(items[1]).toHaveTextContent('203.0.113.7')
  })

  it('gives every session title line the same minimum height as the Sign out button', () => {
    render(<SessionsCard sessions={sessions} isLoading={false} onChanged={vi.fn()} />)
    const lines = Array.from(document.querySelectorAll('[data-slot="session-title-line"]'))
    expect(lines).toHaveLength(2)
    for (const line of lines) expect(line.className).toContain('min-h-control')
  })

  it('signs out one other session after confirmation', async () => {
    revokeSession.mockResolvedValue(true)
    const onChanged = vi.fn()
    const user = userEvent.setup()
    render(<SessionsCard sessions={sessions} isLoading={false} onChanged={onChanged} />)
    // only the other session has a per-row sign out
    const rowButtons = screen.getAllByRole('button', { name: 'Sign out' })
    expect(rowButtons).toHaveLength(1)
    await user.click(rowButtons[0])
    await user.click(screen.getAllByRole('button', { name: 'Sign out' }).at(-1)!)
    expect(revokeSession).toHaveBeenCalledWith('other')
    expect(onChanged).toHaveBeenCalled()
  })

  it('signs out all other sessions', async () => {
    revokeAllSessions.mockResolvedValue(true)
    const user = userEvent.setup()
    render(<SessionsCard sessions={sessions} isLoading={false} onChanged={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: /^sign out other devices$/i }))
    await user.click(screen.getAllByRole('button', { name: /sign out all others/i }).at(-1)!)
    expect(revokeAllSessions).toHaveBeenCalledWith(true)
  })

  it('offers to revoke API keys, ticked, with their number', async () => {
    revokeAllSessions.mockResolvedValue(true)
    const user = userEvent.setup()
    render(
      <SessionsCard sessions={sessions} isLoading={false} onChanged={vi.fn()} activeApiKeys={3} />
    )
    await user.click(screen.getByRole('button', { name: /^sign out other devices$/i }))
    const box = screen.getByRole('checkbox', { name: /also revoke api keys \(3\)/i })
    expect(box).toBeChecked()
    await user.click(box)
    await user.click(screen.getAllByRole('button', { name: /sign out all others/i }).at(-1)!)
    expect(revokeAllSessions).toHaveBeenCalledWith(false)
  })

  it('hides "sign out all others" when this is the only session', () => {
    render(<SessionsCard sessions={[sessions[1]]} isLoading={false} onChanged={vi.fn()} />)
    expect(
      screen.queryByRole('button', { name: /^sign out other devices$/i })
    ).not.toBeInTheDocument()
  })
})

const CHROME_LINUX =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36'
const mk = (id: string, over: Partial<Session> = {}): Session => ({
  id,
  ip_address: '192.0.2.10',
  user_agent: CHROME_LINUX,
  created_at: now,
  last_activity_at: now,
  is_current: false,
  ...over,
})

describe('SessionsCard grouping (R5)', () => {
  beforeEach(() => vi.clearAllMocks())

  it('shows seven sessions of one device as one row that opens to seven', async () => {
    const list = [
      mk('me', { is_current: true }),
      ...Array.from({ length: 7 }, (_, i) => mk(`s${i}`)),
    ]
    render(<SessionsCard sessions={list} isLoading={false} onChanged={vi.fn()} />)
    expect(screen.getAllByRole('listitem')).toHaveLength(2)
    const group = screen.getByRole('button', { name: /7 other sessions/ })
    expect(group).toHaveAttribute('aria-expanded', 'false')
    await userEvent.click(group)
    expect(group).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getAllByRole('button', { name: /^Sign out session/ })).toHaveLength(7)
  })

  it('signs out one session of a group after confirmation', async () => {
    revokeSession.mockResolvedValue(undefined)
    const list = [mk('me', { is_current: true }), mk('a'), mk('b')]
    render(<SessionsCard sessions={list} isLoading={false} onChanged={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: /2 other sessions/ }))
    await userEvent.click(screen.getAllByRole('button', { name: /^Sign out session/ })[0])
    await userEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Sign out' })
    )
    await waitFor(() => expect(revokeSession).toHaveBeenCalledTimes(1))
  })

  it('never merges unknown devices', () => {
    const list = [
      mk('me', { is_current: true }),
      mk('u1', { user_agent: undefined, ip_address: undefined }),
      mk('u2', { user_agent: undefined, ip_address: undefined }),
    ]
    render(<SessionsCard sessions={list} isLoading={false} onChanged={vi.fn()} />)
    expect(screen.getAllByRole('listitem')).toHaveLength(3)
    expect(screen.queryByRole('button', { name: /2 other sessions/ })).toBeNull()
  })

  it('with no other device shows only This device and no sign-out-others button', () => {
    render(
      <SessionsCard
        sessions={[mk('me', { is_current: true })]}
        isLoading={false}
        onChanged={vi.fn()}
      />
    )
    expect(screen.getAllByRole('listitem')).toHaveLength(1)
    expect(screen.queryByRole('button', { name: /Sign out other devices/ })).toBeNull()
  })

  it('says when the group was last used, and "Active now" for this device', () => {
    const list = [
      mk('me', { is_current: true }),
      mk('a', { ip_address: '198.51.100.9' }),
      mk('b', { ip_address: '198.51.100.9' }),
    ]
    render(<SessionsCard sessions={list} isLoading={false} onChanged={vi.fn()} />)
    const items = screen.getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('Active now')
    expect(items[1]).toHaveTextContent(/198\.51\.100\.9, Last active/)
    expect(screen.getByRole('button', { name: /2 sessions/ })).toBeInTheDocument()
  })

  it('names the bulk action "Sign out other devices" and keeps its confirmation', async () => {
    render(
      <SessionsCard
        sessions={[mk('me', { is_current: true }), mk('a')]}
        isLoading={false}
        onChanged={vi.fn()}
      />
    )
    await userEvent.click(screen.getByRole('button', { name: 'Sign out other devices' }))
    expect(screen.getByRole('alertdialog')).toBeInTheDocument()
  })
})
