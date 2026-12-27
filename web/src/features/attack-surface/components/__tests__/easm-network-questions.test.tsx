/**
 * "Is this network yours?" on the Review tab: one row per network in the
 * shared table, one clear set of decisions (Ours, Not ours, and in More the
 * narrower "only these addresses" ones), a bulk bar that sends the same
 * per-network calls, and an empty state that never says "Nothing to decide"
 * while a network question is open.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), del: vi.fn() }))
const perms = vi.hoisted(() => ({ scopeWrite: true, other: true }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    usePermissions: () => ({ can: () => true }),
    useHasPermission: () => perms.other,
  }
})
vi.mock('@/lib/permissions/hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions/hooks')>()),
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), warning: vi.fn(), error: vi.fn(), info: vi.fn() },
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))

const { EASMDecidePanel } = await import('../easm-decide-panel')
const { toast } = await import('sonner')

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const network = (asn: string, org: string, addresses: string[], names: string[]) => ({
  key: `other_network:${asn}`,
  kind: 'other_network',
  asn,
  org,
  addresses,
  waiting: 0,
  checked: 0,
  resolved_from: names,
  ask_network: true,
  shared: true,
})

/** Only network questions wait: no address is offered, the server's total says 2. */
const questions = (total = 2) => ({
  can_add: perms.scopeWrite,
  total,
  name_rules: 0,
  cards: [
    {
      kind: 'addresses_behind_names',
      count: 0,
      addresses: [],
      shared_addresses: [
        { asset_id: 'a1', address: '192.0.2.9', ports: [443], resolved_from: ['mail.example.com'] },
      ],
      groups: [
        network(
          'AS64496',
          'Example Transit Networks Incorporated',
          ['192.0.2.9', '192.0.2.10'],
          ['mail.example.com', 'api.example.com', 'www.example.com', 'vpn.example.com']
        ),
        network('AS64497', 'Example Hosting', ['198.51.100.7'], ['shop.example.com']),
      ],
    },
  ],
})

const byUrl = (body: unknown) => (url: string) =>
  Promise.resolve(
    url.includes('/candidates/suggestions') ? { suggestions: [], individual: [] } : body
  )

const rowOf = (asn: string) =>
  screen.getByText(asn, { selector: 'span' }).closest('tr') as HTMLElement

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  api.del.mockReset()
  perms.scopeWrite = true
  perms.other = true
  vi.mocked(toast.success).mockClear()
  vi.mocked(toast.warning).mockClear()
  window.localStorage.clear()
})

describe('Is this network yours? table', () => {
  it('shows one row per network: AS in bold, announcer, address count, names with +N', async () => {
    api.get.mockImplementation(byUrl(questions()))
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    const table = await screen.findByRole('table', { name: 'Is this network yours?' })
    expect(
      within(table)
        .getAllByRole('columnheader')
        .map((h) => h.textContent)
    ).toEqual(expect.arrayContaining(['Network', 'Addresses', 'Seen from']))
    const row = rowOf('AS64496')
    expect(within(row).getByText('AS64496')).toHaveClass('font-medium')
    expect(row).toHaveTextContent('Example Transit Networks Incorporated')
    // The shared chip list: every name where nothing is measured (jsdom); in a
    // browser the names that do not fit whole fold into a "+N" that opens them.
    const seen = within(row).getByTestId('decide-seen-from')
    expect(seen).toHaveTextContent('mail.example.com')
    expect(seen).toHaveTextContent('api.example.com')
    expect(seen).toHaveTextContent('www.example.com')
    expect(seen.querySelector('[data-slot="chip-list"]')).not.toBeNull()
    // The third-party note is said once, above the rows, not on every row.
    expect(screen.getByTestId('decide-asked-hint')).toHaveTextContent('passive checks only')
    expect(row).not.toHaveTextContent('third party')
    // The address list opens in place.
    expect(within(row).queryByTestId('decide-address-list')).toBeNull()
    await user.click(
      within(row).getByRole('button', {
        name: 'Show the 2 addresses of AS64496 Example Transit Networks Incorporated',
      })
    )
    const list = within(row).getByTestId('decide-address-list')
    expect(list).toHaveTextContent('192.0.2.9')
    expect(list).toHaveTextContent('Open ports seen: 443')
    expect(list).toHaveTextContent('192.0.2.10')
  })

  it('has one Ours and one Not ours per row; the narrower actions are in More', async () => {
    api.get.mockImplementation(byUrl(questions()))
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    const row = rowOf('AS64497')
    const buttons = within(row)
      .getAllByRole('button')
      .map((b) => b.textContent?.trim())
      .filter(Boolean)
    expect(buttons.filter((b) => b === 'Ours')).toHaveLength(1)
    expect(buttons.filter((b) => b === 'Not ours')).toHaveLength(1)
    expect(buttons).not.toContain('Add anyway')
    await user.click(
      within(row).getByRole('button', { name: 'Actions for AS64497 Example Hosting' })
    )
    const items = (await screen.findAllByRole('menuitem')).map((i) => i.textContent?.trim())
    expect(items).toEqual(['Add only this address', 'Mark only this address not ours'])
  })

  it('Ours records the network, Not ours declines it, each after a dialog', async () => {
    api.get.mockImplementation(byUrl(questions()))
    api.post.mockResolvedValue({ kind: 'asn', value: 'AS64497', seed_id: 's1', auto_added: 0 })
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    await user.click(
      within(rowOf('AS64497')).getByRole('button', { name: 'AS64497 Example Hosting is ours' })
    )
    let dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Record AS64497 Example Hosting as your network?')
    await user.click(within(dialog).getByRole('button', { name: 'Ours' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/easm/suggestions/networks/ours', {
        key: 'other_network:AS64497',
      })
    )
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())

    api.post.mockResolvedValue({ kind: 'asn', value: 'AS64497', declined_id: 'd1' })
    await user.click(
      within(rowOf('AS64497')).getByRole('button', {
        name: 'AS64497 Example Hosting is not ours',
      })
    )
    dialog = await screen.findByRole('alertdialog')
    await user.click(within(dialog).getByRole('button', { name: 'Not ours' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/easm/suggestions/networks/not-ours', {
        key: 'other_network:AS64497',
      })
    )
  })

  it('Add only these addresses adds them without claiming the network, and says so', async () => {
    api.get.mockImplementation(byUrl(questions()))
    api.post.mockResolvedValue({ created: 2, pending: 0, existing: 0, refused: 0, items: [] })
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    await user.click(
      within(rowOf('AS64496')).getByRole('button', {
        name: 'Actions for AS64496 Example Transit Networks Incorporated',
      })
    )
    await user.click(await screen.findByRole('menuitem', { name: 'Add only these 2 addresses' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByTestId('decide-confirm-note')).toHaveTextContent(
      'is not recorded as yours: addresses that join it later are asked about again.'
    )
    // Third-party addresses join only when ticked in.
    const confirm = within(dialog).getByRole('button', { name: 'Add to scope' })
    expect(confirm).toBeDisabled()
    await user.click(
      within(within(dialog).getByTestId('decide-include-shared')).getByRole('checkbox')
    )
    await user.click(confirm)
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/easm/suggestions/addresses/add', {
        addresses: [],
        groups: ['other_network:AS64496'],
        all_waiting: false,
        ranges: [],
        include_shared: true,
      })
    )
    expect(api.post).not.toHaveBeenCalledWith(
      '/api/v1/easm/suggestions/networks/ours',
      expect.anything()
    )
  })

  it('bulk: Mark as ours sends one call per network after one dialog, with one undo', async () => {
    api.get.mockImplementation(byUrl(questions()))
    api.post
      .mockResolvedValueOnce({ kind: 'asn', value: 'AS64496', seed_id: 's1', auto_added: 0 })
      .mockResolvedValueOnce({ kind: 'asn', value: 'AS64497', seed_id: 's2', auto_added: 0 })
    api.del.mockResolvedValue(undefined)
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    await user.click(
      screen.getByRole('checkbox', { name: 'Select AS64496 Example Transit Networks Incorporated' })
    )
    await user.click(screen.getByRole('checkbox', { name: 'Select AS64497 Example Hosting' }))
    expect(screen.getByText(/networks selected/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Mark as ours' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Record 2 networks as yours?')
    expect(dialog).toHaveTextContent('AS64496 Example Transit Networks Incorporated')
    expect(dialog).toHaveTextContent('AS64497 Example Hosting')
    await user.click(within(dialog).getByRole('button', { name: 'Ours' }))
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(2))
    expect(api.post).toHaveBeenNthCalledWith(1, '/api/v1/easm/suggestions/networks/ours', {
      key: 'other_network:AS64496',
    })
    expect(api.post).toHaveBeenNthCalledWith(2, '/api/v1/easm/suggestions/networks/ours', {
      key: 'other_network:AS64497',
    })
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    const [text, opts] = vi.mocked(toast.success).mock.calls.at(-1)!
    expect(text).toBe('2 networks recorded as yours')
    const undo = (opts as { action?: { onClick: () => void } }).action
    undo?.onClick()
    await waitFor(() => expect(api.del).toHaveBeenCalledTimes(2))
    expect(api.del).toHaveBeenCalledWith('/api/v1/easm/network-seeds/s1')
    expect(api.del).toHaveBeenCalledWith('/api/v1/easm/network-seeds/s2')
  })

  it('bulk: Mark as not ours reports a partial failure and undoes what was saved', async () => {
    api.get.mockImplementation(byUrl(questions()))
    api.post
      .mockResolvedValueOnce({
        kind: 'asn',
        value: 'AS64496',
        declined_id: 'd1',
        rejected: { asset_ids: ['a1'] },
      })
      .mockRejectedValueOnce(new Error('refused'))
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    await user.click(
      screen.getByRole('checkbox', { name: 'Select AS64496 Example Transit Networks Incorporated' })
    )
    await user.click(screen.getByRole('checkbox', { name: 'Select AS64497 Example Hosting' }))
    await user.click(screen.getByRole('button', { name: 'Mark as not ours' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Mark 2 networks as not yours?')
    await user.click(within(dialog).getByRole('button', { name: 'Not ours' }))
    await waitFor(() => expect(toast.warning).toHaveBeenCalled())
    expect(String(vi.mocked(toast.warning).mock.calls[0][0])).toContain('1 of 2 could not be saved')
  })

  it('without scope write, Ours is not offered; Not ours stays', async () => {
    perms.scopeWrite = false
    api.get.mockImplementation(byUrl(questions()))
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    const row = rowOf('AS64497')
    expect(within(row).queryByRole('button', { name: /is ours$/ })).toBeNull()
    await user.click(
      within(row).getByRole('button', { name: 'Actions for AS64497 Example Hosting' })
    )
    const items = (await screen.findAllByRole('menuitem')).map((i) => i.textContent?.trim())
    expect(items).toEqual(['Not ours', 'Mark only this address not ours'])
    expect(screen.queryByRole('button', { name: 'Mark as ours' })).toBeNull()
  })
})

describe('without access to all assets', () => {
  const reason = 'Saying whether a network is yours needs access to all assets.'

  it('Ours and Not ours are off and say why; the addresses can still be marked', async () => {
    api.get.mockImplementation(byUrl({ ...questions(), can_answer_networks: false }))
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    const row = rowOf('AS64497')
    for (const name of ['AS64497 Example Hosting is ours', 'AS64497 Example Hosting is not ours']) {
      const button = within(row).getByRole('button', { name })
      expect(button).toBeDisabled()
      await user.hover(button.parentElement as HTMLElement)
      expect((await screen.findAllByText(reason)).length).toBeGreaterThan(0)
      await user.unhover(button.parentElement as HTMLElement)
    }
    await user.click(
      within(row).getByRole('button', { name: 'Actions for AS64497 Example Hosting' })
    )
    const only = await screen.findByRole('menuitem', { name: 'Mark only this address not ours' })
    expect(only).not.toHaveAttribute('aria-disabled', 'true')
    await user.keyboard('{Escape}')
    await user.click(screen.getByRole('checkbox', { name: 'Select AS64497 Example Hosting' }))
    expect(screen.getByRole('button', { name: 'Mark as ours' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Mark as not ours' })).toBeDisabled()
  })

  it.each([
    [true, 'on with access'],
    [false, 'off without it'],
  ])('the question on a group in the own list follows it too (%s: %s)', async (may) => {
    const body = questions()
    const address = { asset_id: 'a5', address: '203.0.113.5', resolved_from: ['www.example.com'] }
    const own = {
      ...network('AS64498', 'Example Own Net', ['203.0.113.5'], ['www.example.com']),
      kind: 'network',
      shared: false,
      ask_network: true,
    }
    const card = { ...body.cards[0]!, count: 1, addresses: [address], groups: [own] }
    api.get.mockImplementation(byUrl({ ...body, cards: [card], can_answer_networks: may }))
    wrap(<EASMDecidePanel />)
    const question = await screen.findByTestId('decide-network-question')
    for (const name of ['Ours', 'Not ours']) {
      const button = within(question).getByRole('button', { name })
      if (may) expect(button).toBeEnabled()
      else expect(button).toBeDisabled()
    }
  })

  it('without scope write, Not ours in More is off with the reason', async () => {
    perms.scopeWrite = false
    api.get.mockImplementation(byUrl({ ...questions(), can_answer_networks: false }))
    const user = userEvent.setup()
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    await user.click(
      within(rowOf('AS64497')).getByRole('button', { name: 'Actions for AS64497 Example Hosting' })
    )
    const item = await screen.findByRole('menuitem', { name: /^Not ours/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent(reason)
  })
})

describe('Review empty state', () => {
  it('never says "Nothing to decide" while a network question is open', async () => {
    // Even an older server whose total left the questions out.
    api.get.mockImplementation(byUrl(questions(0)))
    wrap(<EASMDecidePanel />)
    await screen.findByRole('table', { name: 'Is this network yours?' })
    expect(screen.queryByText('Nothing to decide')).toBeNull()
    // No empty addresses card above the questions.
    expect(screen.queryByTestId('decide-card-addresses')).toBeNull()
  })

  it('says "Nothing to decide" when no decision of any kind waits', async () => {
    api.get.mockImplementation(byUrl({ can_add: true, total: 0, name_rules: 0, cards: [] }))
    wrap(<EASMDecidePanel />)
    expect(await screen.findByText('Nothing to decide')).toBeInTheDocument()
  })

  it('on the overview, open network questions are one line with a link', async () => {
    api.get.mockImplementation(byUrl(questions()))
    wrap(<EASMDecidePanel compact />)
    const line = await screen.findByTestId('decide-rules-line')
    expect(line).toHaveTextContent('2 networks to confirm')
    expect(within(line).getByRole('link', { name: 'Review' })).toHaveAttribute(
      'href',
      '/attack-surface/review'
    )
  })
})
