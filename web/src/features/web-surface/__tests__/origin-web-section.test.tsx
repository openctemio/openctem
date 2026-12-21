import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type {
  WebEndpointEventResponse,
  WebEndpointParamResponse,
  WebEndpointResponse,
} from '@/lib/api/generated'

const XSS = '<img src=x onerror=alert(1)>'

const state: {
  endpoints: WebEndpointResponse[]
  events: WebEndpointEventResponse[]
  params: WebEndpointParamResponse[]
} = { endpoints: [], events: [], params: [] }

const list = <T,>(rows: T[]) => ({
  rows,
  total: rows.length,
  error: undefined,
  isLoading: false,
  mutate: vi.fn(),
})

vi.mock('../api/use-web-surface', () => ({
  useWebEndpointStats: () => ({
    data: { total: 3, unauth_sensitive: 1, excluded_untested: 0 },
    isLoading: false,
  }),
  useWebEndpoints: () => list(state.endpoints),
  useWebEndpointEvents: () => list(state.events),
  useWebEndpointsParams: (ids: string[]) => ({
    lists: ids.map(() => state.params),
    isLoading: false,
  }),
  useWebPathCatalog: () => ({ data: { entries: [] } }),
  useWebEndpoint: () => ({ data: undefined, isLoading: false, mutate: vi.fn() }),
  useWebEndpointParams: () => ({ data: { data: [] }, isLoading: false }),
  updateWebEndpoint: vi.fn(),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import {
  OriginChangesTable,
  OriginParametersTable,
  OriginSiteSummary,
} from '../components/origin-web-section'

const endpoint: WebEndpointResponse = {
  id: 'ep-1',
  origin_asset_id: 'a1',
  origin: 'https://shop.example.com',
  method: 'GET',
  path_template: XSS,
  kind: 'page',
  auth_state: 'none',
  in_scope: true,
  state: 'active',
  sources: [],
  technologies: [],
  labels: [],
  param_count: 1,
  first_seen_at: new Date().toISOString(),
  last_seen_at: new Date().toISOString(),
}

function expectInert(container: HTMLElement) {
  expect(container.querySelector('img')).toBeNull()
  expect(container.querySelector('script')).toBeNull()
  expect(container.querySelector('[onerror]')).toBeNull()
}

describe('origin Web tab parts', () => {
  beforeEach(() => {
    state.endpoints = [endpoint]
    state.events = [
      {
        id: 'ev-1',
        endpoint_id: 'ep-1',
        kind: 'appeared',
        method: 'GET',
        path_template: XSS,
        origin: 'https://shop.example.com',
        at: new Date().toISOString(),
      },
    ]
    state.params = [{ location: 'query', name: XSS, risk_hints: ['redirect'], sources: ['crawl'] }]
  })

  it('shows a clear empty state when http_posture is absent', () => {
    render(<OriginSiteSummary assetId="a1" properties={{}} />)
    expect(screen.getByText('No header data yet')).toBeInTheDocument()
  })

  it('lists present and missing headers and cookie flags as inert text', () => {
    const { container } = render(
      <OriginSiteSummary
        assetId="a1"
        properties={{
          http_posture: {
            headers: ['hsts'],
            cookies: [{ name: XSS, secure: true, http_only: false }],
          },
        }}
      />
    )
    const list = screen.getByRole('list', { name: 'Security headers' })
    expect(within(list).getByText(/Strict-Transport-Security: Present/)).toBeInTheDocument()
    expect(within(list).getByText(/Content-Security-Policy: Missing/)).toBeInTheDocument()
    expect(screen.getByText(XSS)).toBeInTheDocument()
    expectInert(container)
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('counts what needs a look; the untested figure applies the scope filter', async () => {
    const onUntested = vi.fn()
    render(<OriginSiteSummary assetId="a1" properties={{}} onUntested={onUntested} />)
    expect(screen.getByText('Sensitive, no auth')).toBeInTheDocument()
    // The endpoint count is the pane's own line, not a second figure here.
    expect(screen.queryByText('Endpoints')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Excluded, untested/ }))
    expect(onUntested).toHaveBeenCalled()
  })

  it('Parameters flattens parameters, renders names as text and opens the endpoint', async () => {
    const onEndpoint = vi.fn()
    const { container } = render(<OriginParametersTable assetId="a1" onEndpoint={onEndpoint} />)
    expect(screen.getAllByText(XSS).length).toBeGreaterThan(0)
    expect(screen.getByText('Open redirect candidate')).toBeInTheDocument()
    expectInert(container)
    await userEvent.click(screen.getByText('Open redirect candidate'))
    expect(onEndpoint).toHaveBeenCalledWith('ep-1')
  })

  it('Changes renders events as text and opens the endpoint', async () => {
    const onEndpoint = vi.fn()
    const { container } = render(<OriginChangesTable assetId="a1" onEndpoint={onEndpoint} />)
    expect(screen.getByText('Appeared')).toBeInTheDocument()
    expect(screen.getAllByText(XSS).length).toBeGreaterThan(0)
    expectInert(container)
    await userEvent.click(screen.getByText('Appeared'))
    expect(onEndpoint).toHaveBeenCalledWith('ep-1')
  })
})
