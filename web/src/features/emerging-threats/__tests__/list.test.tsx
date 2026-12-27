import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { EmergingThreatsList } from '../components/emerging-threats-list'
import { listUrl } from '../api'
import { detail, host, service, summary } from './fixtures'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
// The mocked member holds every permission; the API is the authority.
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  usePermissions: () => ({ can: () => true, permissions: [], isLoading: false }),
  useHasPermission: () => true,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/emerging-threats',
  useSearchParams: () => new URLSearchParams(),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const page = {
  data: [
    summary(),
    summary({
      id: 'a2',
      vuln_id: 'CVE-2026-2000',
      title: 'CVE-2026-2000 \u00b7 Gadget',
      product: 'Gadget',
      product_count: 1,
      level: 'digest',
      in_kev: false,
      kev_ransomware: false,
      epss: 0.006,
      confirmed_hosts: 0,
      likely_hosts: 0,
      possible_hosts: 4,
      internet_facing_hosts: 0,
      critical_hosts: 0,
      state: 'acknowledged',
    }),
  ],
  total: 2,
  page: 1,
  per_page: 25,
  total_pages: 1,
  summary: {
    affected: 2,
    unsure: 3,
    closed: 4,
    open: 2,
    new: 1,
    immediate: 1,
    digest: 1,
    listed: 0,
    kev: 1,
    internet_facing: 1,
  },
}

const renderList = () =>
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <EmergingThreatsList />
    </SWRConfig>
  )

beforeEach(() => {
  // The list reads its filters from the address bar of its own page.
  window.history.replaceState(null, '', '/emerging-threats')
  api.get.mockReset()
  api.get.mockResolvedValue(page)
})

describe('listUrl', () => {
  it('defaults to the threats that affect you, page 1', () => {
    expect(listUrl({})).toBe('/api/v1/emerging-threats?view=affected&page=1&per_page=25')
  })
  it('sends every filter', () => {
    const u = new URL(
      listUrl({
        view: 'unsure',
        level: 'immediate',
        state: 'new',
        internetOnly: true,
        search: ' CVE-2026 ',
        page: 3,
      }),
      'http://x'
    )
    expect(Object.fromEntries(u.searchParams)).toEqual({
      view: 'unsure',
      level: 'immediate',
      state: 'new',
      exposure: 'internet',
      search: 'CVE-2026',
      page: '3',
      per_page: '25',
    })
  })
})

describe('EmergingThreatsList', () => {
  it('opens with the filters of its URL (a dashboard level link)', async () => {
    window.history.replaceState(
      null,
      '',
      '/emerging-threats?view=affected&level=immediate&kev=true'
    )
    renderList()
    await screen.findByText('CVE-2026-1000')
    expect(api.get).toHaveBeenCalledWith(
      '/api/v1/emerging-threats?view=affected&level=immediate&kev=true&page=1&per_page=25'
    )
    expect(api.get).not.toHaveBeenCalledWith(
      '/api/v1/emerging-threats?view=affected&page=1&per_page=25'
    )
    // Active filters show as removable chips under the toolbar.
    expect(screen.getByText('Priority is Act now')).toBeInTheDocument()
    expect(screen.getByText('Known exploited only')).toBeInTheDocument()
  })

  it('the threat column names the product once, never the id twice or a middot', async () => {
    renderList()
    const id = await screen.findByText('CVE-2026-2000')
    const cell = id.closest('td') as HTMLElement
    expect(within(cell).getByText('Gadget')).toBeInTheDocument()
    expect(cell.textContent).not.toContain('\u00b7')
    expect(cell.textContent?.match(/CVE-2026-2000/g)).toHaveLength(1)
    // The first row has two products: "+1".
    const first = (screen.getByText('CVE-2026-1000').closest('td') as HTMLElement).textContent
    expect(first).toContain('Widget')
    expect(first).toContain('+1')
  })

  it('shows priority words, not notification cadence', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    expect(screen.getAllByText('Act now').length).toBeGreaterThan(0)
    expect(screen.getAllByText('This week').length).toBeGreaterThan(0)
    expect(screen.queryByText('Immediate')).not.toBeInTheDocument()
    expect(screen.queryByText('Digest')).not.toBeInTheDocument()
    expect(screen.getByRole('columnheader', { name: 'Priority' })).toBeInTheDocument()
  })

  it('exploit: KEV hides the EPSS figure; without KEV it reads "EPSS" in whole percent', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    expect(screen.getAllByText('Exploited').length).toBeGreaterThan(0)
    expect(screen.queryByText('EPSS 50%')).not.toBeInTheDocument()
    expect(screen.getByText('EPSS <1%')).toBeInTheDocument()
  })

  it('the affected column says the surest hosts in words and the rest as one figure', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    const cells = document.querySelectorAll('[data-slot="affected-cell"]')
    expect(cells).toHaveLength(2)
    // 3 confirmed, 1 likely, 2 possible, 1 internet-facing, 1 crown jewel.
    expect(cells[0].textContent).toBe('3 confirmed+3 not certain')
    // The second row: 0 confirmed, 4 possible, nothing else.
    expect(cells[1].textContent).toBe('4 version unknown')
    const label = cells[1].getAttribute('aria-label') ?? ''
    expect(label).toContain('Affected hosts: 0 confirmed, 0 likely, 4 possibly affected')
    expect(label).not.toMatch(/assets/i)
  })

  it('the strip is five filter tiles: act now, untriaged, this week, known exploited, internet-facing', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    const tiles = document.querySelectorAll('[data-slot="metric-strip"] > *')
    expect(tiles).toHaveLength(5)
    const strip = document.querySelector('[data-slot="metric-strip"]') as HTMLElement
    await userEvent.click(within(strip).getByRole('button', { name: /Untriaged/ }))
    await waitFor(() => expect(window.location.search).toBe('?state=new'))
    await userEvent.click(within(strip).getByRole('button', { name: /Known exploited/ }))
    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith(
        '/api/v1/emerging-threats?view=affected&state=new&kev=true&page=1&per_page=25'
      )
    )
    await userEvent.click(within(strip).getByRole('button', { name: /Act now/ }))
    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith(
        '/api/v1/emerging-threats?view=affected&level=immediate&state=new&kev=true&page=1&per_page=25'
      )
    )
  })

  it('has one row of tabs with the count of each, and opens the one asked for', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    expect(screen.getAllByRole('tablist')).toHaveLength(1)
    expect(screen.getAllByRole('tab').map((el) => el.textContent)).toEqual([
      'Affects you2',
      "Can't tell3",
      'Closed4',
    ])
    expect(screen.getByRole('tab', { name: /Affects you/ })).toHaveAttribute(
      'aria-selected',
      'true'
    )
    await userEvent.click(screen.getByRole('tab', { name: /Can't tell/ }))
    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith(
        '/api/v1/emerging-threats?view=unsure&page=1&per_page=25'
      )
    )
    expect(window.location.search).toBe('?view=unsure')
  })

  it('another tab drops the filters, so its count is the length of its list', async () => {
    window.history.replaceState(null, '', '/emerging-threats?level=immediate&kev=true&page=2')
    renderList()
    await screen.findByText('CVE-2026-1000')
    await userEvent.click(screen.getByRole('tab', { name: /Closed/ }))
    await waitFor(() => expect(window.location.search).toBe('?view=closed'))
  })

  it('every row says since when the threat is known', async () => {
    renderList()
    const row = (await screen.findByText('CVE-2026-1000')).closest('tr') as HTMLElement
    expect(screen.getByRole('columnheader', { name: 'Known since' })).toBeInTheDocument()
    expect(row.textContent).toContain('Oct 17')
    expect(within(row).getByTitle(/Oct 17, 2026/)).toBeInTheDocument()
  })

  it('a closed threat says why and when it closed, without an urgency', async () => {
    window.history.replaceState(null, '', '/emerging-threats?view=closed')
    api.get.mockResolvedValue({
      ...page,
      data: [
        summary({
          state: 'resolved',
          state_reason: 'asset_gone',
          closed_at: '2026-10-20T10:00:00Z',
        }),
        summary({
          id: 'a2',
          vuln_id: 'CVE-2026-2000',
          state: 'not_affected',
          state_reason: 'wrong_product',
          closed_at: '2026-10-21T10:00:00Z',
        }),
      ],
    })
    renderList()
    expect(await screen.findByText('Closed: the hosts were removed')).toBeInTheDocument()
    expect(screen.getByText(/^Not affected: /)).toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: 'Priority' })).toBeNull()
    expect(document.querySelector('[data-slot="metric-strip"]')).toBeNull()
  })

  it('an empty tab says what is empty; filters that match nothing say that', async () => {
    api.get.mockResolvedValue({ ...page, data: [], total: 0 })
    const { unmount } = renderList()
    expect(await screen.findByText('No open threat affects you')).toBeInTheDocument()
    unmount()
    window.history.replaceState(null, '', '/emerging-threats?level=listed')
    renderList()
    expect(await screen.findByText('No threats match these filters')).toBeInTheDocument()
    expect(screen.queryByText('No open threat affects you')).toBeNull()
  })

  it('says once how many threats the open list has, with its filters', async () => {
    api.get.mockResolvedValue({ ...page, total: 1, data: [page.data[0]] })
    window.history.replaceState(null, '', '/emerging-threats?level=immediate')
    renderList()
    await screen.findByText('CVE-2026-1000')
    const counts = document.querySelectorAll('[data-slot="list-count"]')
    expect(counts).toHaveLength(1)
    expect(counts[0]).toHaveTextContent('1 threat')
  })

  it('a list that could not be read has no count, never a zero', async () => {
    api.get.mockRejectedValue(new Error('down'))
    renderList()
    await waitFor(() =>
      expect(document.querySelector('[data-slot="list-count"]')).toHaveAttribute(
        'data-state',
        'failed'
      )
    )
  })

  it('a filter never adds the strip above the toolbar when the tab counts nothing', async () => {
    const none = { new: 0, immediate: 0, digest: 0, listed: 0, kev: 0, internet_facing: 0 }
    api.get.mockResolvedValue({
      ...page,
      data: [],
      total: 0,
      summary: { ...page.summary, ...none, affected: 0, open: 0 },
    })
    const { unmount } = renderList()
    expect(await screen.findByText('No open threat affects you')).toBeInTheDocument()
    expect(document.querySelector('[data-slot="metric-strip"]')).toBeNull()
    unmount()
    window.history.replaceState(null, '', '/emerging-threats?level=immediate')
    renderList()
    expect(await screen.findByText('No threats match these filters')).toBeInTheDocument()
    expect(document.querySelector('[data-slot="metric-strip"]')).toBeNull()
    // The chip is the way back.
    expect(screen.getByText('Priority is Act now')).toBeInTheDocument()
  })

  it('every tab has the same columns, whatever its rows hold', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    const heads = () =>
      screen
        .getAllByRole('columnheader')
        .map((el) => el.textContent)
        .filter(Boolean)
    const affected = heads()
    expect(affected).toEqual(
      expect.arrayContaining(['Priority', 'Exploit', 'Hosts', 'State', 'Known since'])
    )
    expect(affected).not.toContain('Score')
    await userEvent.click(screen.getByRole('tab', { name: /Can't tell/ }))
    await waitFor(() => expect(window.location.search).toBe('?view=unsure'))
    expect(heads()).toEqual(affected)
  })

  it('writes a filter to the URL and back to page 1', async () => {
    window.history.replaceState(null, '', '/emerging-threats?page=3&keep=1')
    renderList()
    await screen.findByText('CVE-2026-1000')
    const strip = document.querySelector('[data-slot="metric-strip"]') as HTMLElement
    await userEvent.click(within(strip).getByRole('button', { name: /This week/ }))
    await waitFor(() => expect(window.location.search).toBe('?keep=1&level=digest'))
    await userEvent.click(within(strip).getByRole('button', { name: /Internet-facing/ }))
    await waitFor(() =>
      expect(window.location.search).toBe('?keep=1&level=digest&exposure=internet')
    )
  })

  it('searching sends the search query', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    await userEvent.type(screen.getByLabelText('Search'), 'CVE-2026-1000')
    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith(
        '/api/v1/emerging-threats?view=affected&search=CVE-2026-1000&page=1&per_page=25'
      )
    )
  })

  it('has one toolbar: no second toolbar row for Display', async () => {
    renderList()
    await screen.findByText('CVE-2026-1000')
    expect(document.querySelectorAll('[data-slot="list-toolbar"]')).toHaveLength(1)
  })

  it('a row action acknowledges the alert', async () => {
    api.post.mockResolvedValue({})
    renderList()
    await screen.findByText('CVE-2026-1000')
    await userEvent.click(screen.getByRole('button', { name: 'Actions for CVE-2026-1000' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Acknowledge' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/emerging-threats/a1/state', {
        state: 'acknowledged',
      })
    )
  })

  it('clicking a row opens the drawer with the score breakdown and product versions', async () => {
    api.get.mockImplementation((url: string) =>
      Promise.resolve(
        url.startsWith('/api/v1/emerging-threats/a1')
          ? detail({
              confirmed_hosts: 2,
              likely_hosts: 1,
              possible_hosts: 1,
              asset_groups: [
                {
                  tier: 'confirmed',
                  hosts: [
                    // One host on two ports: one row, one host for its version.
                    host('192.0.2.20', [
                      service('http', { asset_id: 'as1', asset_name: 'http://192.0.2.20' }),
                      service('https', { asset_id: 'as4', asset_name: 'https://192.0.2.20' }),
                    ]),
                    host(
                      'web-02',
                      [
                        service('', {
                          asset_id: 'as2',
                          asset_name: 'web-02',
                          criticality: 'critical',
                        }),
                      ],
                      { asset_id: 'as2', criticality: 'critical' }
                    ),
                  ],
                },
                {
                  tier: 'likely',
                  hosts: [
                    host('192.0.2.30', [service('https', { asset_id: 'as5', tier: 'likely' })]),
                  ],
                },
                {
                  tier: 'possible',
                  hosts: [
                    host(
                      'web-03',
                      [service('', { asset_id: 'as3', version_seen: '', tier: 'possible' })],
                      { asset_id: 'as3' }
                    ),
                  ],
                },
              ],
            })
          : page
      )
    )
    renderList()
    await userEvent.click(
      await screen
        .findByText('Remote code execution in Widget')
        .catch(() => screen.getByText('Widget'))
    )
    const sheet = await screen.findByTestId('emerging-threat-sheet')
    expect(await within(sheet).findByText('Why it is ranked here')).toBeInTheDocument()
    expect(within(sheet).getByText('Exploitation')).toBeInTheDocument()
    const products = within(sheet).getByTestId('et-products')
    expect(products.textContent).toContain('1.2.3')
    // Three hosts run 1.2.3 (four services), one an unknown version.
    expect(products.textContent).toContain('Hosts: 3')
    expect(products.textContent).toContain('Version unknown')
    expect(products.textContent).not.toMatch(/Assets/)
    // The tile says confirmed hosts only; likely and possible beside it.
    expect(within(sheet).getByText('Hosts confirmed')).toBeInTheDocument()
    expect(within(sheet).getByText('+1 likely, +1 possibly affected')).toBeInTheDocument()
    // One row per host, crown jewels first; the two-port host is one row
    // that lists both services.
    const rows = within(within(sheet).getByTestId('et-top-hosts')).getAllByRole('listitem')
    const top = rows.filter(
      (li) => li.parentElement?.getAttribute('data-testid') === 'et-top-hosts'
    )
    expect(top).toHaveLength(4)
    expect(top[0].textContent).toContain('web-02')
    const twoPorts = top.find((li) => li.textContent?.includes('192.0.2.20')) as HTMLElement
    expect(within(twoPorts).getByRole('link', { name: 'http' })).toHaveAttribute(
      'href',
      '/assets/as1'
    )
    expect(within(twoPorts).getByRole('link', { name: 'https' })).toHaveAttribute(
      'href',
      '/assets/as4'
    )
    expect(within(sheet).getByText('Most important affected hosts')).toBeInTheDocument()
    // The header: one main action, the rest in the header's More menu; the
    // state, priority and exploit chips on one line under the title.
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByRole('button', { name: /Start response/ })).toBeVisible()
    expect(within(dialog).queryByRole('button', { name: 'Acknowledge' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: /Scan affected/ })).toBeNull()
    expect(within(dialog).getByRole('button', { name: 'More actions' })).toBeInTheDocument()
    const meta = dialog.querySelector('[data-slot="et-meta"]') as HTMLElement
    expect(meta.textContent).toContain('New')
    expect(meta.textContent).toContain('Exploited')
  })

  it('shows the API error', async () => {
    // A refusal the API explains in a sentence is shown as written (a bare
    // code reads as the shared "Something went wrong" line: error-state tests).
    api.get.mockRejectedValue(new Error('The threat feed is not reachable right now.'))
    renderList()
    expect(
      await screen.findByText('The threat feed is not reachable right now.')
    ).toBeInTheDocument()
  })
})
