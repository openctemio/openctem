import { describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ComponentProps } from 'react'

import { ConnectionsList } from '../components/connections-list'
import { normalizePublisherHost } from '../lib/use-mcp-labels'
import type { McpConnection } from '../api/connections'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'me' }) }))

const conn: McpConnection = {
  id: 'g1',
  client_name: 'Desk Assistant',
  client_id: 'https://assistant.example/c.json',
  client_kind: 'metadata_document',
  client_host: 'assistant.example',
  user_id: 'u1',
  user_name: 'Alice',
  user_email: 'alice@example.com',
  scopes: ['mcp:findings.read'],
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 86400000).toISOString(),
}

// Another application: rows of one application that were not used since are folded.
const other = (n: number) => ({ id: `g${n}`, client_id: `https://assistant${n}.example/c.json` })

describe('ConnectionsList', () => {
  it('shows a failed load as an error with Retry, not as "no applications"', () => {
    const onRetry = vi.fn()
    render(
      <ConnectionsList
        connections={undefined}
        isLoading={false}
        error={new Error('boom')}
        onRetry={onRetry}
        onRevoke={vi.fn()}
        emptyTitle="No connected applications"
        emptyDescription="none"
      />
    )
    expect(screen.queryByText('No connected applications')).not.toBeInTheDocument()
    expect(screen.getByText("Couldn't load connected applications")).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalled()
  })

  it('says whether a connection reads for its person or only some parts', () => {
    const list = (scopes: string[]) => (
      <ConnectionsList
        connections={[{ ...conn, scopes }]}
        isLoading={false}
        onRevoke={vi.fn()}
        emptyTitle="none"
        emptyDescription="none"
      />
    )
    const { rerender } = render(list(['mcp:findings.read', 'mcp:read', 'mcp:findings.comment']))
    expect(screen.getByText('Read for you')).toBeInTheDocument()
    expect(screen.getByText('Comments')).toBeInTheDocument()
    expect(screen.queryByText('Findings')).toBeNull()
    expect(screen.queryByText('Reads only:')).toBeNull()

    rerender(list(['mcp:findings.read', 'mcp:findings.comment']))
    expect(screen.getByText('Reads only:')).toBeInTheDocument()
    expect(screen.getByText('Findings')).toBeInTheDocument()
    expect(screen.queryByText('Read for you')).toBeNull()
  })

  it('shows the application, its host and the access, and disconnects after confirmation', async () => {
    const onRevoke = vi.fn(async () => {})
    render(
      <ConnectionsList
        connections={[conn]}
        isLoading={false}
        onRevoke={onRevoke}
        emptyTitle="none"
        emptyDescription="none"
      />
    )
    expect(screen.getByText('Desk Assistant')).toBeInTheDocument()
    expect(screen.getByText('Published by assistant.example')).toBeInTheDocument()
    expect(screen.getByText('Findings')).toBeInTheDocument()
    // The owner column is the organization view only.
    expect(screen.queryByText('Alice')).not.toBeInTheDocument()

    // One row menu, as on the other lists.
    await userEvent.click(screen.getByRole('button', { name: 'Actions for Desk Assistant' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: /Disconnect/ }))
    expect(onRevoke).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    fireEvent.click(within(dialog).getByRole('button', { name: /Disconnect/ }))
    await waitFor(() => expect(onRevoke).toHaveBeenCalledWith('g1'))
  })

  it('names the person in the organization view and marks unverified applications', () => {
    render(
      <ConnectionsList
        connections={[{ ...conn, client_kind: 'dynamic', client_host: undefined }]}
        isLoading={false}
        showUser
        onRevoke={vi.fn()}
        emptyTitle="none"
        emptyDescription="none"
      />
    )
    expect(screen.getByText('Alice')).toBeInTheDocument()
    expect(screen.getByText('Unverified')).toBeInTheDocument()
  })

  it('badges a connection that reads what its person reads, and can limit a wide one', async () => {
    const onScope = vi.fn(async () => {})
    render(
      <ConnectionsList
        connections={[
          { ...conn, follows_person: true, full_data: true },
          { ...conn, ...other(2), follows_person: false, full_data: false },
          // A member's own connection follows them without reading everything.
          { ...conn, ...other(3), follows_person: true, full_data: false },
        ]}
        isLoading={false}
        onRevoke={vi.fn()}
        onScope={onScope}
        emptyTitle="none"
        emptyDescription="none"
      />
    )
    // The narrow connection has no badge; only the wide one can be limited.
    expect(screen.getAllByText('Reads what its person reads')).toHaveLength(2)
    expect(screen.queryByText('All organization data')).toBeNull()
    const menus = screen.getAllByRole('button', { name: 'Actions for Desk Assistant' })
    await userEvent.click(menus[1])
    expect(screen.queryByRole('menuitem', { name: 'Limit to own data' })).toBeNull()
    await userEvent.keyboard('{Escape}')
    await userEvent.click(menus[0])
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Limit to own data' }))
    await waitFor(() => expect(onScope).toHaveBeenCalledWith('g1'))
  })

  it('says a connection is narrow and widens it with one button, only where the person reads more', async () => {
    const onReadAsMe = vi.fn(async () => {})
    const list = (more: Partial<Parameters<typeof ConnectionsList>[0]>) => (
      <ConnectionsList
        connections={[
          { ...conn, follows_person: false },
          { ...conn, ...other(2), follows_person: true, full_data: true },
          // A server that does not say: nothing is offered.
          { ...conn, ...other(3) },
        ]}
        isLoading={false}
        onRevoke={vi.fn()}
        emptyTitle="none"
        emptyDescription="none"
        {...more}
      />
    )
    const widen = { name: /Read everything I may read/ }
    const { rerender } = render(list({ onReadAsMe }))
    expect(screen.queryByRole('button', widen)).toBeNull()
    expect(screen.queryByText('Reads only your own data')).toBeNull()

    rerender(list({ onReadAsMe, readsAll: true }))
    expect(screen.getAllByText('Reads only your own data')).toHaveLength(1)
    await userEvent.click(screen.getByRole('button', widen))
    await waitFor(() => expect(onReadAsMe).toHaveBeenCalledWith('g1'))

    // The organization view offers nothing for another person's connection.
    rerender(list({ readsAll: true }))
    expect(screen.queryByRole('button', widen)).toBeNull()
  })

  it('says which connection reads details of findings and can stop that', async () => {
    const onStopDetails = vi.fn(async () => {})
    render(
      <ConnectionsList
        connections={[
          { ...conn, finding_details: true },
          { ...conn, ...other(2) },
        ]}
        isLoading={false}
        onRevoke={vi.fn()}
        onStopDetails={onStopDetails}
        emptyTitle="none"
        emptyDescription="none"
      />
    )
    expect(screen.getAllByText('Details of findings')).toHaveLength(1)
    const menus = screen.getAllByRole('button', { name: 'Actions for Desk Assistant' })
    await userEvent.click(menus[1])
    expect(screen.queryByRole('menuitem', { name: 'Stop details of findings' })).toBeNull()
    await userEvent.keyboard('{Escape}')
    await userEvent.click(menus[0])
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Stop details of findings' }))
    await waitFor(() => expect(onStopDetails).toHaveBeenCalledWith('g1'))
  })

  const comments = { ...conn, scopes: ['mcp:findings.read', 'mcp:work'], asks_first: false }
  const mine = (c: McpConnection, more: Partial<Parameters<typeof ConnectionsList>[0]> = {}) =>
    render(
      <ConnectionsList
        connections={[c]}
        isLoading={false}
        onRevoke={vi.fn()}
        emptyTitle="none"
        emptyDescription="none"
        {...more}
      />
    )

  it('switches "Ask before each change" on and off for one application', async () => {
    const onAskFirst = vi.fn(async () => {})
    const { unmount } = mine(comments, { onAskFirst })
    const off = screen.getByRole('switch', { name: 'Ask before each change, Desk Assistant' })
    expect(off).not.toBeChecked()
    await userEvent.click(off)
    expect(onAskFirst).toHaveBeenCalledWith('g1', true)
    unmount()
    mine({ ...comments, asks_first: true }, { onAskFirst })
    const on = screen.getByRole('switch', { name: /Ask before each change/ })
    expect(on).toBeChecked()
    await userEvent.click(on)
    expect(onAskFirst).toHaveBeenLastCalledWith('g1', false)
  })

  it("shows the person's own answer, whatever the scopes would do", () => {
    const { unmount } = mine({ ...comments, asks_first: true }, { onAskFirst: vi.fn() })
    expect(screen.getByRole('switch')).toBeChecked()
    unmount()
    mine({ ...conn, scopes: ['mcp:findings.comment'], asks_first: false }, { onAskFirst: vi.fn() })
    expect(screen.getByRole('switch')).not.toBeChecked()
    expect(screen.queryByText(/confirmed by you/)).toBeNull()
  })

  it('offers the switch for any application that may change something', () => {
    mine(
      { ...conn, scopes: ['mcp:findings.read', 'mcp:findings.work'], asks_first: false },
      { onAskFirst: vi.fn() }
    )
    expect(screen.getByRole('switch')).not.toBeChecked()
  })

  it('has nothing to switch where the organization asks or the application only reads', () => {
    const onAskFirst = vi.fn()
    const { unmount } = mine(comments, { onAskFirst, organizationChanges: 'ask' })
    expect(screen.queryByRole('switch')).toBeNull()
    expect(screen.getByText('Your organization asks before each change')).toBeInTheDocument()
    unmount()
    mine({ ...conn, asks_first: true }, { onAskFirst })
    expect(screen.queryByRole('switch')).toBeNull()
  })

  it('only tells the organization which applications ask', () => {
    mine({ ...comments, asks_first: true }, { showUser: true })
    expect(screen.queryByRole('switch')).toBeNull()
    expect(screen.getByText('Asks before each change')).toBeInTheDocument()
  })

  describe('in the organization list', () => {
    const rows: McpConnection[] = [
      { ...comments, id: 'mine', client_name: 'Mine', user_id: 'me' },
      { ...comments, id: 'asks', client_name: 'Theirs', user_id: 'u2', asks_first: true },
      { ...comments, id: 'runs', client_name: 'Other', user_id: 'u3', asks_first: false },
    ]
    const org = (more: Partial<ComponentProps<typeof ConnectionsList>> = {}) =>
      render(
        <ConnectionsList
          connections={rows}
          isLoading={false}
          showUser
          ownUserId="me"
          onAskFirst={vi.fn()}
          onRevoke={vi.fn()}
          emptyTitle="none"
          emptyDescription="none"
          {...more}
        />
      )

    it("has the switch on the viewer's own connection only", async () => {
      const onAskFirst = vi.fn(async () => {})
      org({ onAskFirst })
      expect(screen.getAllByRole('switch')).toHaveLength(1)
      await userEvent.click(screen.getByRole('switch', { name: 'Ask before each change, Mine' }))
      expect(onAskFirst).toHaveBeenCalledWith('mine', true)
    })

    it("says on another person's connection that only they change it", () => {
      org()
      expect(
        screen.getByText('Asks before each change. Only its person can change this.')
      ).toBeInTheDocument()
      expect(
        screen.getByText('Does not ask before each change. Only its person can change this.')
      ).toBeInTheDocument()
    })

    it('has no switch at all where the organization asks', () => {
      org({ organizationChanges: 'ask' })
      expect(screen.queryByRole('switch')).toBeNull()
      expect(screen.getAllByText('Your organization asks before each change')).toHaveLength(3)
    })

    it('gives no switch while the viewer is not known', () => {
      org({ ownUserId: '' })
      expect(screen.queryByRole('switch')).toBeNull()
    })
  })

  it('shows 20 rows, then more on request', async () => {
    const many = Array.from({ length: 23 }, (_, i) => ({
      ...conn,
      id: `g${i}`,
      client_id: `https://app${i}.example/c.json`,
      client_name: `App ${i}`,
    }))
    render(
      <ConnectionsList
        connections={many}
        isLoading={false}
        onRevoke={vi.fn()}
        emptyTitle="none"
        emptyDescription="none"
      />
    )
    expect(screen.getAllByRole('listitem')).toHaveLength(20)
    expect(screen.getByText('20 of 23')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show 3 more' }))
    expect(screen.getAllByRole('listitem')).toHaveLength(23)
    expect(screen.queryByRole('button', { name: /Show \d+ more/ })).toBeNull()
  })

  describe('earlier connections of one application', () => {
    const day = (n: number) => new Date(Date.UTC(2026, 0, n)).toISOString()
    /** A connection made on day `made`, last used on day `used`. */
    const made = (id: string, n: number, used?: number, over?: Partial<McpConnection>) => ({
      ...conn,
      id,
      created_at: day(n),
      last_used_at: used === undefined ? undefined : day(used),
      last_used_ip: used === undefined ? undefined : `192.0.2.${n}`,
      ...over,
    })
    const show = (connections: McpConnection[], onRevoke = vi.fn(async () => {})) =>
      render(
        <ConnectionsList
          connections={connections}
          isLoading={false}
          onRevoke={onRevoke}
          emptyTitle="none"
          emptyDescription="none"
        />
      )
    const rows = () => screen.queryAllByRole('button', { name: 'Actions for Desk Assistant' })
    const fold = () => screen.queryByRole('button', { name: /earlier connection/ })

    const fiveLogins = [
      made('g5', 20, 21),
      made('g4', 15, 16),
      made('g3', 10, 11),
      made('g2', 5, 6),
      made('g1', 1, 2),
    ]

    it('shows the newest and folds those not used since, which can still be disconnected', async () => {
      const onRevoke = vi.fn(async () => {})
      show(fiveLogins, onRevoke)
      expect(rows()).toHaveLength(1)
      const button = screen.getByRole('button', {
        name: '4 earlier connections, not used since, Desk Assistant',
      })
      expect(button).toHaveTextContent('4 earlier connections, not used since')
      expect(button).toHaveAttribute('aria-expanded', 'false')
      expect(onRevoke).not.toHaveBeenCalled()

      await userEvent.click(button)
      expect(button).toHaveAttribute('aria-expanded', 'true')
      expect(rows()).toHaveLength(5)
      expect(screen.getByText(/from 192\.0\.2\.1,/)).toBeInTheDocument()

      await userEvent.click(rows()[4])
      await userEvent.click(await screen.findByRole('menuitem', { name: /Disconnect/ }))
      const dialog = await screen.findByRole('alertdialog')
      await userEvent.click(within(dialog).getByRole('button', { name: 'Disconnect' }))
      await waitFor(() => expect(onRevoke).toHaveBeenCalledWith('g1'))
      expect(onRevoke).toHaveBeenCalledTimes(1)
    })

    it('does not depend on the order the rows came in', () => {
      show([...fiveLogins].reverse())
      expect(rows()).toHaveLength(1)
      expect(screen.getByText(/from 192\.0\.2\.20,/)).toBeInTheDocument()
    })

    it('shows both where two machines are in use', () => {
      show([made('g2', 10, 12), made('g1', 1, 11)])
      expect(rows()).toHaveLength(2)
      expect(fold()).toBeNull()
    })

    it('folds an older one never used, and shows a newest one never used', () => {
      show([made('g2', 10), made('g1', 1)])
      expect(rows()).toHaveLength(1)
      expect(screen.getByText(/never used/)).toBeInTheDocument()
      expect(fold()).toHaveTextContent('1 earlier connection, not used since')
    })

    it('keeps two people, and two applications of one name, apart', () => {
      show([
        made('g3', 10, undefined),
        made('g2', 5, undefined, { user_id: 'u2' }),
        made('g1', 1, undefined, { client_id: 'https://other.example/c.json' }),
      ])
      expect(rows()).toHaveLength(3)
      expect(fold()).toBeNull()
    })

    it('counts applications, not sign-ins, towards the first 20 rows', () => {
      const many = Array.from({ length: 20 }, (_, i) =>
        made(`a${i}`, 10, undefined, { client_id: `https://app${i}.example/c.json` })
      )
      show([...many, made('old', 1, undefined, { client_id: 'https://app0.example/c.json' })])
      expect(rows()).toHaveLength(20)
      expect(fold()).not.toBeNull()
      expect(screen.queryByRole('button', { name: /Show \d+ more/ })).toBeNull()
    })
  })

  describe('the question before disconnecting', () => {
    const ask = async (c: McpConnection, showUser = true) => {
      render(
        <ConnectionsList
          connections={[c]}
          isLoading={false}
          showUser={showUser}
          onRevoke={vi.fn()}
          emptyTitle="none"
          emptyDescription="none"
        />
      )
      await userEvent.click(screen.getByRole('button', { name: 'Actions for Desk Assistant' }))
      await userEvent.click(await screen.findByRole('menuitem', { name: 'Disconnect' }))
      return within(await screen.findByRole('alertdialog')).getByRole('heading').textContent
    }

    it('names the person of somebody else’s connection', async () => {
      expect(await ask(conn)).toBe('Disconnect Desk Assistant of Alice?')
    })

    it('uses the address of the row for a person without a name', async () => {
      expect(await ask({ ...conn, user_name: undefined })).toBe(
        'Disconnect Desk Assistant of alice@example.com?'
      )
    })

    it('names nobody for your own connection', async () => {
      expect(await ask({ ...conn, user_id: 'me' })).toBe('Disconnect Desk Assistant?')
    })

    it('names nobody where the row does not', async () => {
      expect(await ask(conn, false)).toBe('Disconnect Desk Assistant?')
      cleanup()
      expect(await ask({ ...conn, user_name: undefined, user_email: undefined })).toBe(
        'Disconnect Desk Assistant?'
      )
    })
  })

  it('shows the empty state', () => {
    render(
      <ConnectionsList
        connections={[]}
        isLoading={false}
        onRevoke={vi.fn()}
        emptyTitle="Nothing here"
        emptyDescription="x"
      />
    )
    expect(screen.getByText('Nothing here')).toBeInTheDocument()
  })
})

describe('normalizePublisherHost', () => {
  it('keeps a host name, lower-cased', () => {
    expect(normalizePublisherHost(' Desk.Example.NET ')).toBe('desk.example.net')
  })
  it('takes the host of a pasted address', () => {
    expect(normalizePublisherHost('https://desk.example.net/oauth/client.json')).toBe(
      'desk.example.net'
    )
  })
  it('refuses what the API refuses', () => {
    for (const bad of [
      '',
      'localhost',
      '*.example.com',
      'a.example/x',
      'a b.example',
      'x'.repeat(254) + '.com',
    ]) {
      expect(normalizePublisherHost(bad)).toBeNull()
    }
  })
})
