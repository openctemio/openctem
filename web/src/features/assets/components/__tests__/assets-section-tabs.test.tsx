/**
 * Assets tabs: Needs attention carries how many reasons have work (the rows of
 * that page's reasons list, never a sum of assets), hidden at zero and while
 * loading, named for screen readers as "Needs attention N reasons need work"
 * (the visible text first, the unit as screen-reader-only words and a hover
 * title, never an aria-label). The counts are asked only when the tab is
 * visible, and sent only by the pages that send those requests anyway
 * (inventory, Needs attention and its reasons); the rest read the cache.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  hidden: [] as string[],
  count: undefined as number | undefined,
  pathname: '/assets',
  calls: [] as [string[], boolean | undefined, { cacheOnly?: boolean } | undefined][],
}))

vi.mock('next/navigation', () => ({ usePathname: () => state.pathname }))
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
vi.mock('../attention/use-attention-count', () => ({
  useAttentionSummary: (
    visible: ReadonlySet<string>,
    enabled?: boolean,
    opts?: { cacheOnly?: boolean }
  ) => {
    state.calls.push([[...visible], enabled, opts])
    return { counts: {}, withWork: enabled === false ? undefined : state.count }
  },
}))

import { AssetsSectionTabs } from '../assets-section-tabs'

beforeEach(() => {
  state.hidden = []
  state.count = undefined
  state.calls = []
  state.pathname = '/assets'
})

describe('AssetsSectionTabs', () => {
  it('shows how many reasons have work beside Needs attention', () => {
    state.count = 3
    render(<AssetsSectionTabs />)
    const tab = screen.getByRole('link', { name: /^Needs attention\s*3\s*reasons need work$/ })
    expect(tab).not.toHaveAttribute('aria-label')
    expect(tab).toHaveAttribute('href', '/assets/attention')
    expect(tab.querySelector('[data-slot=tabs-count]')).toHaveTextContent('3')
    // The unit is on hover too, so the bare number is never unexplained.
    expect(tab.querySelector('[title="3 reasons need work"]')).not.toBeNull()
    // Every reason the reader may open is counted.
    expect(state.calls.at(-1)![0]).toEqual(
      expect.arrayContaining(['decide_monitoring', 'no_owner', 'unscanned', 'duplicates'])
    )
    // Only that tab has a count.
    const counted = screen
      .getAllByRole('link')
      .filter((a) => a.querySelector('[data-slot=tabs-count]'))
    expect(counted).toEqual([tab])
  })

  it('says "reason" for one', () => {
    state.count = 1
    render(<AssetsSectionTabs />)
    expect(
      screen.getByRole('link', { name: /^Needs attention\s*1\s*reason needs work$/ })
    ).toBeVisible()
  })

  it.each([
    ['zero', 0],
    ['loading', undefined],
  ])('shows no count and the plain label when %s', (_, count) => {
    state.count = count
    render(<AssetsSectionTabs />)
    const tab = screen.getByRole('link', { name: 'Needs attention' })
    expect(tab).not.toHaveAttribute('aria-label')
    expect(tab.querySelector('[data-slot=tabs-count]')).toBeNull()
  })

  it('asks for no count when Needs attention is not shown', () => {
    state.hidden = ['/assets/attention']
    state.count = 3
    render(<AssetsSectionTabs />)
    expect(screen.queryByRole('link', { name: /Needs attention/ })).toBeNull()
    expect(state.calls.length).toBeGreaterThan(0)
    expect(state.calls.every(([, enabled]) => enabled === false)).toBe(true)
  })

  it.each([
    ['/assets', false],
    ['/assets/attention', false],
    ['/assets/groups', true],
    ['/assets/changes', true],
    ['/assets/attention/no-owner', false],
    ['/assets/suggestions', false],
    ['/assets/duplicates', false],
  ])('on %s the count is cache only: %s', (path, cacheOnly) => {
    state.pathname = path
    render(<AssetsSectionTabs />)
    const [, enabled, opts] = state.calls.at(-1)!
    expect(enabled).toBe(true)
    expect(opts).toEqual({ cacheOnly })
  })
})
