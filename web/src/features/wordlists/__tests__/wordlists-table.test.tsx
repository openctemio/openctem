/**
 * The organization's wordlists are the shared DataTable: search, column
 * kinds, phone cards, and each row's Edit and Delete in its row menu. A
 * reader without the write permission still sees both, disabled with the
 * reason, as the inline buttons were.
 */
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

const state = { canWrite: true, empty: false }
const row = (over: Record<string, unknown>) => ({
  id: 'w1',
  name: 'Branch codes',
  description: 'Two-letter branch prefixes',
  purpose: 'dns-labels',
  enabled: true,
  version: 2458,
  lines: 12840,
  sha256: 'x',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-02T00:00:00Z',
  ...over,
})
vi.mock('../api/use-wordlists', () => ({
  useWordlists: () => ({
    data: {
      items: state.empty
        ? []
        : [row({}), row({ id: 'w2', name: '', description: '', enabled: false, lines: 3 })],
      limit: 10,
    },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  deleteWordlist: vi.fn(),
  invalidateWordlists: vi.fn(),
  updateWordlist: vi.fn(),
}))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: (p: string) => p === 'read' || state.canWrite }),
  Permission: { ContentPacksRead: 'read', ContentPacksWrite: 'write' },
}))
vi.mock('../components/wordlist-dialog', () => ({ WordlistDialog: () => null }))
vi.mock('../components/wordlist-preview', () => ({ WordlistPreviewCard: () => null }))

import { WordlistsPanel } from '../components/wordlists-panel'

async function openMenu(name: string) {
  await userEvent.click(screen.getAllByRole('button', { name: `Actions for ${name}` })[0])
  return screen.findByRole('menu')
}

describe('WordlistsPanel list', () => {
  it('lists the lists in the shared table with formatted counts and a name for a blank one', () => {
    state.canWrite = true
    state.empty = false
    render(<WordlistsPanel />)
    const table = screen.getByRole('table')
    expect(within(table).getAllByText('Branch codes').length).toBeGreaterThan(0)
    expect(within(table).getByText('12,840')).toBeTruthy()
    // A version is a counter, not an amount: no digit grouping.
    expect(within(table).getAllByText('2458').length).toBeGreaterThan(0)
    expect(within(table).getByText('Untitled list')).toBeTruthy()
    expect(within(table).getAllByRole('switch')).toHaveLength(2)
    // No inline Edit or trash buttons on the row: they are in the row menu.
    expect(within(table).queryByRole('button', { name: 'Edit' })).toBeNull()
  })

  it('offers Edit and Delete in the row menu, Delete asking first', async () => {
    state.canWrite = true
    state.empty = false
    render(<WordlistsPanel />)
    const menu = await openMenu('Branch codes')
    expect(within(menu).getByRole('menuitem', { name: /Edit/ })).not.toHaveAttribute(
      'aria-disabled',
      'true'
    )
    await userEvent.click(within(menu).getByRole('menuitem', { name: /Delete/ }))
    expect(await screen.findByRole('alertdialog')).toBeTruthy()
  })

  it('keeps Edit and Delete visible but disabled for a reader without the write permission', async () => {
    state.canWrite = false
    state.empty = false
    render(<WordlistsPanel />)
    expect(within(screen.getByRole('table')).getAllByRole('switch')[0]).toBeDisabled()
    const menu = await openMenu('Branch codes')
    for (const name of [/Edit/, /Delete/])
      expect(within(menu).getByRole('menuitem', { name })).toHaveAttribute('aria-disabled', 'true')
  })

  it('says when a search matches nothing', async () => {
    state.canWrite = true
    state.empty = false
    render(<WordlistsPanel />)
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search wordlists' }), 'zzz')
    expect(await screen.findByText('No lists match this search')).toBeTruthy()
  })

  it('shows the empty state and no search when there are no lists', () => {
    state.canWrite = true
    state.empty = true
    render(<WordlistsPanel />)
    expect(screen.getByText('No lists yet')).toBeTruthy()
    expect(screen.queryByRole('searchbox')).toBeNull()
  })
})
