import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { WebPathEndpoint, WebPathFolder, WebPathLevel } from '../api/use-web-paths'

const XSS = '<img src=x onerror=alert(1)>'

const state = vi.hoisted(() => ({
  phone: false,
  path: '/',
  setPath: vi.fn(),
  endpoint: '',
  setEndpoint: vi.fn(),
  levels: {} as Record<string, unknown>,
  calls: [] as { path: string; options: Record<string, unknown>; filters: unknown }[],
}))

vi.mock('../api/use-web-paths', () => ({
  useWebPaths: (
    _id: string,
    path: string,
    filters: unknown,
    options: Record<string, unknown> = {}
  ) => {
    state.calls.push({ path, options, filters })
    return { data: state.levels[path], error: undefined, isLoading: false, mutate: vi.fn() }
  },
}))
vi.mock('@/hooks/use-mobile', () => ({
  useIsMobile: () => state.phone,
  useIsTablet: () => false,
}))
vi.mock('@/hooks/use-url-param', async (orig) => ({
  ...(await orig<typeof import('@/hooks/use-url-param')>()),
  useUrlFilter: (key: string) =>
    key === 'endpoint' ? [state.endpoint, state.setEndpoint] : [state.path, state.setPath],
}))
vi.mock('../components/endpoint-sheet', () => ({
  EndpointSheet: ({ endpointId }: { endpointId: string | null }) =>
    endpointId ? <div role="dialog">sheet {endpointId}</div> : null,
}))
vi.mock('../components/endpoint-detail', () => ({
  EndpointDetail: ({ endpointId, onBack }: { endpointId: string; onBack?: () => void }) => (
    <div data-testid="endpoint-pane">
      pane {endpointId}
      {onBack && (
        <button type="button" onClick={onBack}>
          back
        </button>
      )}
    </div>
  ),
}))
vi.mock('../components/origin-web-section', () => ({
  OriginSiteSummary: () => <div data-testid="site-summary">site summary</div>,
  OriginParametersTable: ({ onEndpoint }: { onEndpoint: (id: string) => void }) => (
    <button type="button" onClick={() => onEndpoint('ep-9')}>
      parameters table
    </button>
  ),
  OriginChangesTable: () => <div>changes table</div>,
}))
vi.mock('@/features/scans/components/lazy-dialogs', () => ({
  LazyScanAssetsDialog: ({ open, title }: { open: boolean; title?: string }) =>
    open ? <div role="dialog">{title}</div> : null,
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { OriginPathsTab } from '../components/origin-paths-tab'

const totals = {
  recorded: 3,
  endpoints: 3,
  hidden: 1,
  out_of_scope: 1,
  findings: 2,
  unrecorded_findings: 0,
  top_severity: 'critical',
  origin_findings: 1,
  capped: false,
}

const folder = (name: string, extra: Partial<WebPathFolder> = {}): WebPathFolder => ({
  name,
  path: `/${name}`,
  param: false,
  endpoints: 2,
  out_of_scope: 0,
  findings: 0,
  has_folders: true,
  ...extra,
})

const endpoint: WebPathEndpoint = {
  id: 'ep-1',
  origin_asset_id: 'a1',
  origin: 'https://shop.example.com',
  method: 'GET',
  path_template: `/api/${XSS}`,
  kind: 'page',
  auth_state: 'none',
  in_scope: false,
  state: 'active',
  sources: [],
  technologies: [],
  labels: [],
  param_count: 0,
  first_seen_at: new Date().toISOString(),
  last_seen_at: new Date().toISOString(),
  finding_count: 2,
  top_severity: 'critical',
}

const level = (over: Partial<WebPathLevel> = {}): WebPathLevel => ({
  path: '/',
  totals,
  folders: [
    folder('api', { findings: 2, top_severity: 'critical' }),
    folder('admin', { out_of_scope: 2 }),
  ],
  folders_truncated: false,
  endpoints: [endpoint],
  endpoint_total: 1,
  page: 1,
  per_page: 50,
  ...over,
})

function expectInert(container: HTMLElement) {
  expect(container.querySelector('img')).toBeNull()
  expect(container.querySelector('[onerror]')).toBeNull()
}

describe('OriginPathsTab', () => {
  beforeEach(() => {
    state.phone = false
    state.path = '/'
    state.setPath = vi.fn()
    state.endpoint = ''
    state.setEndpoint = vi.fn()
    state.calls = []
    state.levels = { '/': level() }
  })

  it('shows the tree and the endpoints under the selected path, as text', () => {
    const { container } = render(
      <OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl />
    )
    const tree = screen.getByRole('tree', { name: 'Paths of this site' })
    expect(within(tree).getByText('api')).toBeInTheDocument()
    // An out-of-scope folder stays listed, marked.
    expect(within(tree).getByRole('img', { name: '2 out of scope' })).toBeInTheDocument()
    // The two numbers of a row are labelled: a column header names them, and
    // the findings count is coloured by, and reads out, the worst finding.
    const nav = screen.getByRole('navigation', { name: 'Paths of this site' })
    expect(within(nav).getByText('Endpoints')).toBeInTheDocument()
    expect(within(nav).getByText('Findings')).toBeInTheDocument()
    expect(within(tree).getAllByText(/open findings, the worst critical/).length).toBeGreaterThan(0)
    // The heading is the selected node, in full.
    expect(screen.getByTestId('path-node-address')).toHaveTextContent('https://shop.example.com/')
    expect(screen.getAllByText(`/api/${XSS}`).length).toBeGreaterThan(0)
    expectInert(container)
    // Desktop: all endpoints below the node, one page; the tree loads its levels without endpoints.
    expect(state.calls.some((c) => c.path === '/' && c.options.perPage === 0)).toBe(true)
    expect(
      state.calls.some(
        (c) => c.path === '/' && c.options.here === false && c.options.findings === true
      )
    ).toBe(true)
  })

  it('says what filters hide and shows everything again in one step', async () => {
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.getByText(/1 hidden by filters/)).toBeInTheDocument()
    // The default filter is named, never silent.
    expect(screen.getByTestId('paths-chip-hideStatic')).toHaveTextContent('Static files hidden')
    await userEvent.click(screen.getByRole('button', { name: 'Show all' }))
    expect(screen.queryByTestId('paths-chip-hideStatic')).toBeNull()
    // Gone endpoints come back too: Show all hides nothing.
    const last = state.calls[state.calls.length - 1]
    expect(last.filters).toMatchObject({ hideStatic: false, includeGone: true, hide4xx: false })
  })

  it('selects a node with the keyboard and moves through the tree', () => {
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    const items = screen.getAllByRole('treeitem')
    expect(items[0]).toHaveAttribute('tabindex', '0')
    items[0].focus()
    fireEvent.keyDown(items[0], { key: 'ArrowDown' })
    expect(document.activeElement).toBe(items[1])
    fireEvent.keyDown(items[1], { key: 'Enter' })
    expect(state.setPath).toHaveBeenCalledWith('/api')
    fireEvent.keyDown(items[1], { key: 'ArrowLeft' })
    expect(document.activeElement).toBe(items[0])
  })

  it('shows a picked endpoint in the detail pane, never in a sheet as well', async () => {
    const { rerender } = render(
      <OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />
    )
    await userEvent.click(screen.getAllByText(`/api/${XSS}`)[0])
    expect(state.setEndpoint).toHaveBeenCalledWith('ep-1')
    state.endpoint = 'ep-1'
    rerender(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.getByTestId('endpoint-pane')).toHaveTextContent('pane ep-1')
    // Two panes: the tree stays, the node pane gives way, no overlay.
    expect(screen.getByRole('tree')).toBeInTheDocument()
    expect(screen.queryByTestId('path-node-pane')).toBeNull()
    expect(screen.queryByRole('dialog')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'back' }))
    expect(state.setEndpoint).toHaveBeenCalledWith('')
  })

  it('on a phone a picked endpoint opens the sheet and no pane', () => {
    state.phone = true
    state.endpoint = 'ep-1'
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.getByRole('dialog')).toHaveTextContent('sheet ep-1')
    expect(screen.queryByTestId('endpoint-pane')).toBeNull()
  })

  it('a leaf with one endpoint shows that endpoint at once, without a back link', () => {
    state.path = '/api/x'
    state.levels['/api/x'] = level({ path: '/api/x', folders: [] })
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.getByTestId('endpoint-pane')).toHaveTextContent('pane ep-1')
    expect(screen.queryByRole('button', { name: 'back' })).toBeNull()
  })

  it('shows the host whole above the tree and only path segments in it', () => {
    const long = 'https://quote-stream-service-internal.example.com.vn'
    render(<OriginPathsTab assetId="a1" assetName={long} canCrawl={false} />)
    const host = screen.getByTestId('path-tree-host')
    expect(host).toHaveTextContent('quote-stream-service-internal.example.com.vn')
    // Wrapped, never cut in the middle or at the end.
    expect(host.querySelector('[class*=overflow-wrap]')).not.toBeNull()
    expect(host.querySelector('.truncate')).toBeNull()
    const root = screen.getAllByRole('treeitem')[0]
    expect(root).not.toHaveTextContent('example.com.vn')
  })

  it('puts the site summary at the root only', () => {
    const { unmount } = render(
      <OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />
    )
    expect(screen.getByTestId('site-summary')).toBeInTheDocument()
    unmount()
    state.path = '/api'
    state.levels['/api'] = level({ path: '/api', folders: [folder('v1', { path: '/api/v1' })] })
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.queryByTestId('site-summary')).toBeNull()
  })

  it('opens the site parameters as an overlay and a row picks its endpoint', async () => {
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    await userEvent.click(screen.getByRole('button', { name: 'Parameters' }))
    await userEvent.click(await screen.findByRole('button', { name: 'parameters table' }))
    expect(state.setEndpoint).toHaveBeenCalledWith('ep-9')
  })

  it('on a phone lists one level with a breadcrumb back up', async () => {
    state.phone = true
    state.path = '/api'
    state.levels['/api'] = level({
      path: '/api',
      folders: [folder('{int}', { path: '/api/{int}', param: true })],
    })
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.queryByRole('tree')).toBeNull()
    expect(screen.getByTestId('drill-down-breadcrumb')).toBeInTheDocument()
    expect(state.calls.some((c) => c.path === '/api' && c.options.here === true)).toBe(true)
    await userEvent.click(screen.getByRole('button', { name: /Variable segment/ }))
    expect(state.setPath).toHaveBeenCalledWith('/api/{int}')
  })

  it('says a never-crawled site has no paths, with Crawl only when the viewer may scan', async () => {
    state.levels = {
      '/': level({
        totals: { ...totals, recorded: 0, endpoints: 0, findings: 0 },
        folders: [],
        endpoints: [],
      }),
    }
    const { unmount } = render(
      <OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />
    )
    expect(screen.getByText('This site has not been crawled yet')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Crawl this site' })).toBeNull()
    // The site summary stays reachable before the first crawl.
    expect(screen.getByTestId('site-summary')).toBeInTheDocument()
    unmount()
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl />)
    await userEvent.click(screen.getByRole('button', { name: 'Crawl this site' }))
    expect(screen.getByRole('dialog')).toHaveTextContent('Crawl this site')
  })

  it('shows the findings of a site a scanner hit but no crawl recorded, with files as files', () => {
    const finding = (id: string, title: string, severity: string, path: string) => ({
      id,
      title,
      severity,
      status: 'new',
      path,
    })
    state.levels = {
      '/': level({
        totals: { ...totals, recorded: 0, endpoints: 0, hidden: 0, findings: 3 },
        folders: [
          folder('wp-content', { endpoints: 0, findings: 2, top_severity: 'high' }),
          folder('readme.html', { endpoints: 0, findings: 1, has_folders: false }),
        ],
        endpoints: [],
        endpoint_total: 0,
        node_findings: [
          finding('f1', 'Outdated plugin', 'high', '/wp-content/plugins/x/readme.txt'),
          finding('f2', `Theme ${XSS}`, 'medium', '/wp-content/themes/a/style.css'),
          finding('f3', 'Readme exposed', 'info', '/readme.html'),
        ],
        node_finding_total: 3,
      }),
    }
    const { container } = render(
      <OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl />
    )
    // No empty table and no "nothing here": the findings, and why there are no endpoints.
    expect(screen.queryByRole('table')).toBeNull()
    expect(screen.getByTestId('path-node-uncrawled')).toHaveTextContent(/No crawl has recorded/)
    const list = screen.getByRole('list', { name: 'Open findings under this path' })
    expect(within(list).getAllByRole('link')).toHaveLength(3)
    expect(within(list).getByText(`Theme ${XSS}`)).toBeInTheDocument()
    expectInert(container)
    // A leaf path (no child) is a file; a path with children a folder.
    const tree = screen.getByRole('tree')
    const kinds = Array.from(tree.querySelectorAll('[data-node-kind]')).map((n) =>
      n.getAttribute('data-node-kind')
    )
    expect(kinds).toEqual(['root', 'folder', 'file'])
  })

  it('says which filters hide everything here, with Clear filters and Show all paths', async () => {
    state.path = '/api'
    state.levels['/api'] = level({
      path: '/api',
      totals: { ...totals, endpoints: 0, hidden: 4, findings: 0 },
      folders: [],
      endpoints: [],
      endpoint_total: 0,
    })
    render(<OriginPathsTab assetId="a1" assetName="https://shop.example.com" canCrawl={false} />)
    expect(screen.getByText('The filters hide everything here')).toBeInTheDocument()
    expect(screen.getByText('Filters in force: Static files hidden.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show all paths' }))
    expect(state.setPath).toHaveBeenCalledWith('/')
    const last = state.calls[state.calls.length - 1]
    expect(last.filters).toMatchObject({ hideStatic: false, includeGone: true })
  })
})
