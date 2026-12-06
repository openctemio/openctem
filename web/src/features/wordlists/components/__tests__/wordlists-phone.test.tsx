import { render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const list = {
  items: [
    {
      id: 'w1',
      name: 'Branch codes',
      description: '',
      purpose: 'dns-labels',
      enabled: true,
      version: 245,
      lines: 294,
      sha256: 'x',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-02T00:00:00Z',
    },
    {
      id: 'w2',
      name: '',
      description: '',
      purpose: 'dns-labels',
      enabled: false,
      version: 1,
      lines: 3,
      sha256: 'y',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-02T00:00:00Z',
    },
  ],
  limit: 10,
}
vi.mock('../../api/use-wordlists', () => ({
  useWordlists: () => ({ data: list, error: undefined, isLoading: false, mutate: vi.fn() }),
  deleteWordlist: vi.fn(),
  invalidateWordlists: vi.fn(),
  updateWordlist: vi.fn(),
}))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: () => true }),
  Permission: { ContentPacksRead: 'a', ContentPacksWrite: 'b' },
}))
vi.mock('../wordlist-dialog', () => ({ WordlistDialog: () => null }))
vi.mock('../wordlist-preview', () => ({ WordlistPreviewCard: () => null }))

import { WordlistsPanel } from '../wordlists-panel'

describe('WordlistsPanel on a phone', () => {
  it('keeps the switch and the actions in view by hiding Version and Updated below sm', () => {
    render(<WordlistsPanel />)
    const table = screen.getByTestId('wordlists-table')
    const head = within(table).getAllByRole('columnheader')
    const hidden = head
      .filter((h) => h.className.includes('max-sm:hidden'))
      .map((h) => h.textContent)
    expect(hidden).toEqual(['Version', 'Updated'])
    // The in-use switch and the actions are never hidden.
    expect(within(table).getAllByRole('switch').length).toBe(2)
  })

  it('names a list that has no name', () => {
    render(<WordlistsPanel />)
    expect(within(screen.getByTestId('wordlists-table')).getByText('Untitled')).toBeInTheDocument()
  })
})
