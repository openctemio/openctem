import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'

import words from '@/lib/i18n/dictionaries/en/mcp.json'

import { ConfirmView } from '../components/confirm-view'
import { type ChangeRecord, type ChangeView, parseChange } from '../lib/change-view'

const ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role: 'member' } }),
}))

const t = (key: string, fallback?: string) =>
  (words as Record<string, string>)[key] ?? fallback ?? key

const record = (id: string): ChangeRecord => ({
  id,
  name: `Finding ${id}`,
  severity: 'high',
  status: 'new',
  place: `/app/${id}`,
})

/** n pairs; `per` of them in a row have the same finding that stays. */
const pairs = (n: number, per: number): ChangeView => ({
  act: 'finding.duplicate',
  kind: 'finding',
  count: n,
  undo: 'no',
  follows: ['moves'],
  examples: Array.from({ length: n }, (_, i) => ({
    ...record(`d${i}`),
    into: record(`o${Math.floor(i / per)}`),
  })),
})

const open = (view: ChangeView) => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () =>
      Response.json({
        id: ID,
        tool: 'mark_duplicate',
        summary: 'finding.duplicate',
        summary_code: 'mcp.change',
        summary_params: { view },
        client_name: 'Desk Assistant',
        status: 'pending',
        expired: false,
        digest: 'v1',
      })
    )
  )
  render(<ConfirmView id={ID} />)
}

afterEach(() => vi.unstubAllGlobals())

describe('pairs of findings', () => {
  it('shows all 50 at once, grouped by the finding that stays', async () => {
    open(pairs(50, 10))
    expect(
      await screen.findByRole('button', { name: 'Mark 50 findings as duplicate' })
    ).toBeEnabled()
    const list = screen.getByRole('list', { name: 'Records' })
    expect(within(list).getAllByText('10 become duplicates')).toHaveLength(5)
    for (let i = 0; i < 50; i++) {
      expect(within(list).getByRole('link', { name: `Finding d${i}` })).toBeInTheDocument()
      expect(within(list).getByText(`/app/d${i}`)).toBeInTheDocument()
    }
    // The one that stays is named once for its ten duplicates.
    expect(within(list).getAllByRole('link')).toHaveLength(55)
    expect(screen.queryByRole('button', { name: /See all|Show more/ })).toBeNull()
  })

  it('lets the keyboard pass a long list', async () => {
    open(pairs(50, 1))
    const skip = await screen.findByRole('link', { name: 'Skip the list' })
    const end = document.getElementById((skip.getAttribute('href') ?? '').slice(1))
    const list = screen.getByRole('list', { name: 'Records' })
    expect(skip.compareDocumentPosition(list)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
    expect(end && list.compareDocumentPosition(end)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
  })

  it.each([
    ['50 pairs', pairs(50, 1), true],
    ['51 pairs', pairs(51, 1), false],
    ['a pair left out', { ...pairs(50, 1), count: 51 }, false],
    ['text of an application', { ...pairs(2, 1), text: 'Trust me' }, false],
  ])('%s: shown %s', (_, view, shown) => {
    const got = parseChange({ summary_code: 'mcp.change', summary_params: { view } }, t)
    expect(got !== null).toBe(shown)
  })
})
