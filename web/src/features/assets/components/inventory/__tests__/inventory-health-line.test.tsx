/**
 * Inventory health line: the four figures from the attention summary, each a
 * link to the list that fixes it, only the ones above zero, "N+" when the
 * server stopped counting, the duplicates figure only when its reason is
 * visible to the reader, and nothing at all while loading or when all are 0.
 * The "not seen lately" link sends the params the server counts with.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { buildAssetQueryParams } from '../../../hooks/use-assets'
import { attributionQuery, parseInventoryFilters } from '../../../lib/inventory-url'

type Figures = Partial<Record<string, { count: number; capped: boolean }>> | undefined

const state = vi.hoisted(() => ({
  hidden: [] as string[],
  figures: undefined as Figures,
}))

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
  useLinkStatus: () => ({ pending: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useVisibleSectionTabs: (rows: { href: string }[]) =>
    rows.filter((r) => !state.hidden.includes(r.href)),
}))
vi.mock('../../attention/use-attention-count', () => ({
  useInventoryHealth: () => state.figures,
}))

import { InventoryHealthLine, NOT_SEEN_LATELY_HREF } from '../inventory-health-line'

beforeEach(() => {
  state.hidden = []
  state.figures = undefined
})

const n = (count: number, capped = false) => ({ count, capped })

describe('InventoryHealthLine', () => {
  it('links every figure above zero to its list', () => {
    state.figures = {
      missing_details: n(12),
      missing_link: n(1),
      duplicates: n(3),
      not_seen_lately: n(9),
    }
    render(<InventoryHealthLine />)
    const links = screen.getAllByRole('link')
    expect(links.map((a) => [a.textContent, a.getAttribute('href')])).toEqual([
      ['12 assets miss details', '/assets/attention/missing-details'],
      ['1 asset misses a link', '/assets/attention/missing-link'],
      ['3 possible duplicates', '/assets/duplicates'],
      ['9 not seen lately', NOT_SEEN_LATELY_HREF],
    ])
    // Plain commas between figures, never a middot.
    expect(screen.getByTestId('inventory-health').textContent).not.toMatch(/[·•]/)
  })

  it('leaves out zeros and draws nothing when every figure is zero or unknown', () => {
    state.figures = { missing_details: n(0), missing_link: n(4), duplicates: n(0) }
    const { rerender, container } = render(<InventoryHealthLine />)
    expect(screen.getAllByRole('link')).toHaveLength(1)
    state.figures = { missing_details: n(0), missing_link: n(0) }
    rerender(<InventoryHealthLine />)
    expect(container).toBeEmptyDOMElement()
    state.figures = undefined
    rerender(<InventoryHealthLine />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says "N+" when the server stopped counting', () => {
    state.figures = { missing_details: n(10000, true) }
    render(<InventoryHealthLine />)
    expect(screen.getByRole('link')).toHaveTextContent('10,000+ assets miss details')
  })

  it('hides the duplicates figure when the reader may not open the duplicate reviews', () => {
    state.hidden = ['/assets/duplicates']
    state.figures = { duplicates: n(5), not_seen_lately: n(2) }
    render(<InventoryHealthLine />)
    expect(screen.getAllByRole('link').map((a) => a.getAttribute('data-figure'))).toEqual([
      'not_seen_lately',
    ])
  })
})

describe('not seen lately link', () => {
  it('sends the params the server counts (assetlist.NotSeenLatelyParams)', () => {
    const src = readFileSync(
      resolve(__dirname, '../../../../../../../server/pkg/domain/assetlist/attention.go'),
      'utf8'
    )
    const m = src.match(/const NotSeenLatelyParams = "([^"]+)"/)
    expect(m).not.toBeNull()
    const server = Object.fromEntries(new URLSearchParams(m![1]))
    const filters = parseInventoryFilters(new URLSearchParams(NOT_SEEN_LATELY_HREF.split('?')[1]))
    const sent = buildAssetQueryParams({ ...filters, attribution: attributionQuery(filters) })
    for (const [k, v] of Object.entries(server)) expect(sent[k]).toBe(v)
  })
})
