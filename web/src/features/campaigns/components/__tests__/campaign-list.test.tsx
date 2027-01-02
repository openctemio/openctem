/**
 * The Campaigns page: one list of both kinds, tabs by stage group with their
 * counts, kind and type filters limited to the kinds the person may see, rows
 * that open each kind's own page, and New campaign only with a write
 * permission.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { CampaignListItem, CampaignListResponse } from '../../api/campaigns-api'
import { ApiClientError } from '@/lib/api/error-handler'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const state = vi.hoisted(() => ({
  perms: new Set<string>(),
  response: undefined as CampaignListResponse | undefined,
  error: undefined as unknown,
  counts: {} as Record<string, number | undefined>,
  lastQuery: undefined as unknown,
  mutate: vi.fn(),
  push: vi.fn(),
  phone: false,
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => state.phone }))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: state.push, replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/campaigns',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => state.perms.has(p) }),
}))
vi.mock('../../api/campaigns-api', async (orig) => ({
  ...(await orig<typeof import('../../api/campaigns-api')>()),
  useCampaigns: (q: unknown) => {
    state.lastQuery = q
    return { data: state.response, error: state.error, isLoading: false, mutate: state.mutate }
  },
  useCampaignTabCounts: () => state.counts,
}))

import { CampaignList } from '../campaign-list'

const item = (over: Partial<CampaignListItem>): CampaignListItem => ({
  kind: 'test',
  id: 'c1',
  type: 'pentest',
  name: 'Payments web app, Q1 pentest',
  status: 'in_progress',
  stage: 'work',
  start_date: '2027-01-06T00:00:00Z',
  end_date: '2099-01-24T00:00:00Z',
  lead_name: 'Minh',
  progress: 55,
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
  ...over,
})

const page = (
  data: CampaignListItem[],
  kinds: CampaignListResponse['kinds'] = ['test', 'fix']
) => ({
  data,
  total: data.length,
  page: 1,
  per_page: 25,
  total_pages: 1,
  kinds,
})

beforeEach(() => {
  window.history.replaceState(null, '', '/campaigns')
  state.perms = new Set([
    'pentest:campaigns:read',
    'findings:remediation:read',
    'pentest:campaigns:write',
    'findings:remediation:write',
  ])
  state.error = undefined
  state.counts = { active: 2, planned: 4, closed: 57 }
  state.response = page([
    item({}),
    item({
      kind: 'fix',
      id: 'f1',
      type: 'emergency',
      name: 'CVE-2026-41234 emergency',
      stage: 'work',
      start_date: undefined,
      lead_name: undefined,
      progress: 33,
      open_items: 2,
    }),
  ])
  state.push.mockReset()
})

describe('Campaigns page', () => {
  it('with no tab in the address opens the first one that holds a campaign', () => {
    state.counts = { active: 0, planned: 4, closed: 0 }
    state.response = page([])
    render(<CampaignList />)
    expect(screen.getByTestId('campaigns-tab-planned')).toHaveAttribute('aria-selected', 'true')
    expect(state.lastQuery).toMatchObject({ tab: 'planned' })
  })

  it('stays on Active, with its invitation to create one, when there is no campaign at all', () => {
    state.counts = { active: 0, planned: 0, closed: 0 }
    state.response = page([])
    render(<CampaignList />)
    expect(screen.getByTestId('campaigns-tab-active')).toHaveAttribute('aria-selected', 'true')
    expect(screen.getAllByRole('button', { name: /New campaign/ }).length).toBeGreaterThan(0)
  })

  it('keeps the tab the address names, empty or not', () => {
    window.history.replaceState(null, '', '/campaigns?tab=active')
    state.counts = { active: 0, planned: 4, closed: 0 }
    state.response = page([])
    render(<CampaignList />)
    expect(screen.getByTestId('campaigns-tab-active')).toHaveAttribute('aria-selected', 'true')
  })

  it('lists both kinds with kind, stage, window, progress and lead', () => {
    render(<CampaignList />)
    expect(screen.getByRole('heading', { level: 1, name: 'Campaigns' })).toBeInTheDocument()
    for (const col of ['Campaign', 'Type', 'Stage', 'Window', 'Progress', 'Lead'])
      expect(screen.getAllByText(col).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Testing').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Fixing').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Emergency response').length).toBeGreaterThan(0)
    expect(screen.getAllByText(/Due /).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Minh').length).toBeGreaterThan(0)
    // Never a raw type key.
    expect(screen.queryByText('emergency')).toBeNull()
  })

  it('on a phone the campaign name uses the body role, not the 16px default', () => {
    state.phone = true
    try {
      render(<CampaignList />)
      const card = document.querySelector('[data-slot="campaign-card"]') as HTMLElement
      const name = card.querySelector('a') as HTMLElement
      expect(name.className).toContain('text-body')
    } finally {
      state.phone = false
    }
  })

  it('says "Not shown to you" only to a client, and "No findings yet" to the team', () => {
    state.response = page([item({ progress: undefined, my_role: 'lead' })])
    const { unmount } = render(<CampaignList />)
    expect(document.querySelector('[title="No findings yet"]')).not.toBeNull()
    expect(document.querySelector('[title="Not shown to you"]')).toBeNull()
    unmount()
    state.response = page([item({ progress: undefined, my_role: 'client' })])
    render(<CampaignList />)
    expect(document.querySelector('[title="Not shown to you"]')).not.toBeNull()
    expect(document.querySelector('[title="No findings yet"]')).toBeNull()
  })

  it('links each row to its kind’s own page', () => {
    render(<CampaignList />)
    const hrefs = Array.from(document.querySelectorAll('a[data-slot="campaign-name"]')).map((a) =>
      a.getAttribute('href')
    )
    expect(hrefs).toEqual(['/campaigns/c1', '/campaigns/f1'])
  })

  // Owner report 2026-12-22: the list did not look like the others.
  it('names a row with the shared name link: one line, a cut-text tooltip, a plain click opens', () => {
    render(<CampaignList />)
    const link = document.querySelector('a[data-slot="campaign-name"]') as HTMLAnchorElement
    // RowNameLink: its own title is the cut-text tooltip, never a bare browser title.
    expect(link).toHaveAttribute('data-cut-tooltip')
    expect(link).toHaveAttribute('data-row-open')
    // One line: the type is its own column, not a second line under the name.
    const cell = link.closest('td')!
    expect(cell.textContent).toBe('Payments web app, Q1 pentest')
    fireEvent.click(link)
    expect(state.push).toHaveBeenCalledWith('/campaigns/c1')
    state.push.mockReset()
    fireEvent.click(link, { ctrlKey: true })
    expect(state.push).not.toHaveBeenCalled()
  })

  it('shows Type as the shared classification tag; Kind is off by default, still under Display', () => {
    render(<CampaignList />)
    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent)
    expect(headers).toEqual(
      expect.arrayContaining(['Campaign', 'Type', 'Stage', 'Window', 'Progress', 'Lead'])
    )
    expect(headers).not.toContain('Kind')
    const row = document.querySelector('tbody tr') as HTMLElement
    const tags = Array.from(row.querySelectorAll('[data-slot="tag"]')).map((t) => t.textContent)
    expect(tags).toEqual(['Pentest'])
    // The Kind filter stays.
    expect(screen.getByRole('button', { name: /^Kind/ })).toBeInTheDocument()
  })

  it('sets no text size of its own in a cell: the table gives it', () => {
    render(<CampaignList />)
    const own = Array.from(document.querySelectorAll('tbody [class]')).filter((el) =>
      /(^|\s)text-(sm|xs|base)(\s|$)/.test(el.getAttribute('class') ?? '')
    )
    // Chips and the shared progress cell carry their own role size (12 px).
    const strays = own.filter(
      (el) =>
        !el.closest('[data-slot="tag"],[data-slot="status-chip"],[data-slot="progress-cell"]') &&
        !el.matches('[data-slot="tag"],[data-slot="status-chip"],[data-slot="progress-cell"]')
    )
    expect(strays.map((e) => e.outerHTML.slice(0, 80))).toEqual([])
  })

  it('has one tab row, Active, Planned and Closed, with their counts', () => {
    render(<CampaignList />)
    expect(screen.getAllByRole('tablist')).toHaveLength(1)
    const tabs = screen.getAllByRole('tab').map((t) => t.textContent)
    expect(tabs).toEqual(['Active2', 'Planned4', 'Closed57'])
    expect(screen.getByRole('tab', { name: /Active/ })).toHaveAttribute('aria-selected', 'true')
  })

  it('reads the tab, kind and type from the address', () => {
    window.history.replaceState(null, '', '/campaigns?tab=closed&kind=fix&type=emergency')
    render(<CampaignList />)
    expect(state.lastQuery).toMatchObject({ tab: 'closed', kind: 'fix', types: ['emergency'] })
  })

  it('drops a type of another kind and an unknown tab', () => {
    window.history.replaceState(null, '', '/campaigns?tab=nope&kind=fix&type=red_team')
    render(<CampaignList />)
    expect(state.lastQuery).toMatchObject({ tab: 'active', kind: 'fix', types: [] })
  })

  it('switching tabs writes the tab to the address', async () => {
    render(<CampaignList />)
    await userEvent.click(screen.getByRole('tab', { name: /Planned/ }))
    expect(window.location.search).toContain('tab=planned')
  })

  it('offers the Kind filter only when the person may see both kinds', () => {
    state.response = page([item({})], ['test'])
    render(<CampaignList />)
    expect(screen.queryByRole('button', { name: /^Kind/ })).toBeNull()
    expect(screen.getByRole('button', { name: /^Type/ })).toBeInTheDocument()
  })

  it('offers New campaign only with a write permission of a visible kind', () => {
    state.perms = new Set(['pentest:campaigns:read', 'findings:remediation:read'])
    const { unmount } = render(<CampaignList />)
    expect(screen.queryByRole('button', { name: 'New campaign' })).toBeNull()
    unmount()
    state.perms.add('findings:remediation:write')
    render(<CampaignList />)
    expect(screen.getByRole('button', { name: 'New campaign' })).toBeInTheDocument()
  })

  it('says a refused read is about access, not an empty list', () => {
    state.response = undefined
    state.error = new ApiClientError('no campaign kind is readable', 'FORBIDDEN', 403)
    render(<CampaignList />)
    expect(screen.queryByRole('tablist')).toBeNull()
    expect(screen.queryByText(/No campaign is running/)).toBeNull()
  })

  it('shows a failed read with Retry, not an empty list', () => {
    state.response = undefined
    state.error = new Error('boom: upstream timeout')
    render(<CampaignList />)
    expect(screen.queryByText(/No campaign is running/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(state.mutate).toHaveBeenCalled()
  })

  it('an empty tab does not claim the organization has no campaigns', () => {
    state.response = page([])
    render(<CampaignList />)
    const empty = screen.getByText('No campaign is running').closest('div')!
    expect(within(document.body).getByText(/campaigns you are on/)).toBeInTheDocument()
    expect(empty).toBeTruthy()
  })
})
