/**
 * What the Campaigns page asks the API for when it opens: a tab it has already
 * read as a list is not read a second time for its count.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const get = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ get, post: vi.fn() }))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/campaigns',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}))

import { CampaignList } from '../campaign-list'

const answer = (total: number) => ({
  data: [],
  total,
  page: 1,
  per_page: 25,
  total_pages: 1,
  kinds: ['test', 'fix'],
})

beforeEach(() => {
  window.history.replaceState(null, '', '/campaigns')
  get.mockReset()
  get.mockImplementation((url: string) => {
    const stage = new URL(url, 'http://x').searchParams.get('stage')
    return Promise.resolve(answer(stage === 'plan' ? 4 : 0))
  })
})

describe('Campaigns page requests', () => {
  it('reads each tab once when Active is empty and Planned opens by itself', async () => {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <CampaignList />
      </SWRConfig>
    )
    await waitFor(() =>
      expect(screen.getByTestId('campaigns-tab-planned')).toHaveAttribute('aria-selected', 'true')
    )
    await waitFor(() => expect(screen.getByTestId('campaigns-tab-planned')).toHaveTextContent('4'))
    await new Promise((r) => setTimeout(r, 50))
    const asked = get.mock.calls.map(([url]) => {
      const p = new URL(url as string, 'http://x').searchParams
      return `${p.get('stage')?.split(',')[0]}:${p.get('per_page')}`
    })
    expect(asked.sort()).toEqual(['closed:1', 'plan:1', 'plan:25', 'work:25'])
    expect(screen.getByTestId('campaigns-tab-active')).toHaveTextContent(/^Active$/)
  })
})
