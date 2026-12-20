import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { WebEndpointParamResponse, WebEndpointResponse } from '@/lib/api/generated'

const state = vi.hoisted(() => ({
  endpoint: undefined as WebEndpointResponse | undefined,
  params: [] as WebEndpointParamResponse[],
  perms: new Set<string>(['assets:write', 'findings:verify']),
  findings: [] as { id: string; title: string; severity: string; status: string; path: string }[],
  pathCalls: [] as { path: string; options: Record<string, unknown> }[],
  originCount: undefined as number | undefined,
  patternFilters: [] as unknown[],
  update: vi.fn(),
  retest: vi.fn(),
}))

vi.mock('../api/use-web-surface', () => ({
  useWebEndpoint: () => ({
    data: state.endpoint,
    error: state.endpoint ? undefined : new Error('not found'),
    isLoading: false,
    mutate: vi.fn(),
  }),
  useWebEndpointParams: () => ({ data: { data: state.params }, isLoading: false }),
  useWebPathPatterns: (f: unknown, _p: unknown, enabled: boolean) => {
    state.patternFilters.push({ f, enabled })
    return {
      rows: state.originCount === undefined ? [] : [{ origin_count: state.originCount }],
      total: 1,
      isLoading: false,
    }
  },
  updateWebEndpoint: (...a: unknown[]) => state.update(...a),
}))
vi.mock('../api/use-web-paths', () => ({
  useWebPaths: (_a: string, path: string, _f: unknown, options: Record<string, unknown>) => {
    state.pathCalls.push({ path, options })
    return {
      data: { node_findings: state.findings, node_finding_total: state.findings.length },
      isLoading: false,
      mutate: vi.fn(),
    }
  },
}))
vi.mock('@/features/findings/api/triage-api', () => ({
  requestRetest: (id: string) => state.retest(id),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: (p: string) => state.perms.has(p),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { EndpointSheet } from '../components/endpoint-sheet'
import {
  EndpointDetail,
  endpointKind,
  endpointUrl,
  samePathHref,
  statusText,
} from '../components/endpoint-detail'

const base: WebEndpointResponse = {
  id: 'ep-1',
  origin_asset_id: 'asset-1',
  origin: 'https://shop.example.com',
  method: 'POST',
  path_template: '/admin/users/{int}',
  path_hash: 'h-admin',
  example_path: '/admin/users/42',
  kind: 'form',
  auth_state: 'none',
  in_scope: true,
  state: 'active',
  sources: ['dast'],
  last_tool: 'nuclei',
  last_status: 200,
  technologies: [],
  labels: [],
  param_count: 1,
  first_seen_at: new Date().toISOString(),
  last_seen_at: new Date().toISOString(),
}

const finding = (id: string, severity: string) => ({
  id,
  title: `Finding ${id}`,
  severity,
  status: 'new',
  path: '/admin/users/{int}',
})

describe('EndpointDetail', () => {
  beforeEach(() => {
    state.perms = new Set(['assets:write', 'findings:verify'])
    state.findings = []
    state.pathCalls = []
    state.patternFilters = []
    state.originCount = undefined
    state.update.mockReset()
    state.retest.mockReset().mockResolvedValue({})
    state.params = [
      {
        location: 'form',
        name: 'redirect_uri',
        risk_hints: ['ssrf_candidate'],
        sources: ['js'],
        required: false,
      },
    ]
    state.endpoint = base
  })

  it('shows the endpoint as text, its parameter names and no values', () => {
    render(<EndpointSheet endpointId="ep-1" onClose={() => {}} />)
    expect(screen.getByText('/admin/users/{int}')).toBeInTheDocument()
    const list = screen.getByRole('list', { name: 'Parameters' })
    expect(within(list).getByText('redirect_uri')).toBeInTheDocument()
    expect(within(list).getByText('SSRF candidate')).toBeInTheDocument()
    expect(screen.getByText('Values are never stored.')).toBeInTheDocument()
    // The path is never a link that fetches it.
    expect(screen.queryByRole('link', { name: /admin\/users/ })).toBeNull()
    expect(screen.queryByText(/never tested/i)).toBeNull()
  })

  it('says what the chips mean and leaves out what is not known', () => {
    state.endpoint = {
      ...base,
      method: 'GET',
      path_template: '/actuator',
      example_path: '/actuator',
      kind: 'page',
      content_type: 'application/vnd.spring-boot.actuator.v3+json',
      auth_state: 'unknown',
      catalog: {
        key: 'spring-actuator',
        title: 'Spring Boot actuator index',
        severity: 'medium',
        category: 'debug',
      },
    }
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    const status = screen.getByText('200 OK')
    expect(status.closest('[title]')).toHaveAttribute('title', 'Last answer: 200 OK')
    expect(screen.getByText('Sensitive path: Spring Boot actuator index')).toBeInTheDocument()
    // No grey "Unknown" chip with no meaning.
    expect(screen.queryByText('Unknown')).toBeNull()
    // A JSON answer is an API, whatever the stored fallback kind says.
    expect(screen.getByText('Type').nextSibling).toHaveTextContent('API')
    expect(screen.queryByText('Page')).toBeNull()
    // The example path equals the header: not repeated.
    expect(screen.queryByText('Example path')).toBeNull()
    // The tool that saw it last joins "Last seen".
    expect(screen.getByText('by nuclei')).toBeInTheDocument()
    expect(screen.queryByText('Last tool')).toBeNull()
  })

  it('opens the most severe finding in one click and retests the findings after a confirm', async () => {
    state.findings = [finding('f-1', 'critical'), finding('f-2', 'low')]
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(screen.getByRole('link', { name: 'Open top finding' })).toHaveAttribute(
      'href',
      '/findings/f-1'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Retest' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Re-checks 2 open findings at this path.')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Retest' }))
    await waitFor(() => expect(state.retest).toHaveBeenCalledTimes(2))
    expect(state.retest).toHaveBeenCalledWith('f-1')
    expect(state.retest).toHaveBeenCalledWith('f-2')
  })

  it('offers Retest only to members who may verify findings, and nothing to retest without findings', () => {
    state.findings = [finding('f-1', 'high')]
    state.perms = new Set(['assets:write'])
    const { unmount } = render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(screen.getByRole('link', { name: 'Open finding' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Retest' })).toBeNull()
    unmount()
    state.findings = []
    state.perms = new Set(['assets:write', 'findings:verify'])
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(screen.queryByRole('button', { name: 'Retest' })).toBeNull()
    expect(screen.getByText('No open findings at this path.')).toBeInTheDocument()
  })

  it('keeps Ignore behind More actions and asks before ignoring', async () => {
    state.update.mockResolvedValue({ ...base, state: 'ignored' })
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(screen.queryByRole('button', { name: 'Ignore' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Ignore' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(state.update).not.toHaveBeenCalled()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Ignore' }))
    await waitFor(() => expect(state.update).toHaveBeenCalledWith('ep-1', { state: 'ignored' }))
  })

  it('offers no More menu to a reader who may not change assets or scan', () => {
    state.perms = new Set()
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
  })

  it('links the same path on every asset by its hash, with the count', () => {
    state.originCount = 12
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(state.patternFilters[0]).toEqual({ f: { pathHash: 'h-admin' }, enabled: true })
    const link = screen.getByTestId('same-path-link')
    expect(link).toHaveTextContent('On 12 assets')
    expect(link).toHaveAttribute(
      'href',
      '/attack-surface/web?tab=endpoints&path_hash=h-admin&path=%2Fadmin%2Fusers%2F%7Bint%7D'
    )
  })

  it('hides the link when no other asset serves the path', () => {
    state.originCount = 1
    render(<EndpointDetail endpointId="ep-1" variant="pane" />)
    expect(screen.queryByTestId('same-path-link')).toBeNull()
  })

  it('says when the endpoint cannot be read, with Retry and Back, never an endless skeleton', () => {
    state.endpoint = undefined
    const onBack = vi.fn()
    render(<EndpointDetail endpointId="ep-1" variant="pane" onBack={onBack} />)
    expect(screen.getByTestId('endpoint-detail-error')).toBeInTheDocument()
    expect(screen.queryByTestId('endpoint-detail-loading')).toBeNull()
    expect(screen.getByRole('button', { name: 'All endpoints here' })).toBeInTheDocument()
  })

  it('flags an excluded endpoint as untested and links to the exclusion', () => {
    state.endpoint = { ...base, in_scope: false, exclusion_id: 'ex-1' }
    render(<EndpointSheet endpointId="ep-1" onClose={() => {}} />)
    expect(screen.getByText('Never tested')).toBeInTheDocument()
    expect(screen.getByText(/No findings does not mean safe/)).toBeInTheDocument()
    const links = screen.getAllByRole('link', { name: /exclusion/i })
    expect(links.every((l) => l.getAttribute('href') === '/scope?tab=exclusions')).toBe(true)
  })

  it('lists the open findings at the path, linked, their path masked as the server sent it', () => {
    state.findings = [{ ...finding('f-1', 'critical'), title: '<b>SQL injection</b>' }]
    render(<EndpointSheet endpointId="ep-1" onClose={() => {}} />)
    expect(state.pathCalls[0]).toEqual({
      path: '/admin/users/{int}',
      options: { here: true, findings: true, perPage: 0 },
    })
    const list = screen.getByRole('list', { name: 'Findings at this path' })
    expect(within(list).getByRole('link')).toHaveAttribute('href', '/findings/f-1')
    expect(within(list).getByText('<b>SQL injection</b>')).toBeInTheDocument()
    expect(screen.getByText('Matched by path, any method.')).toBeInTheDocument()
  })
})

describe('endpoint detail helpers', () => {
  it('names a status with its reason phrase', () => {
    expect(statusText(200)).toBe('200 OK')
    expect(statusText(403)).toBe('403 Forbidden')
    expect(statusText(299)).toBe('299')
    expect(statusText(undefined)).toBe('')
  })

  it('states a kind only when it is known', () => {
    expect(endpointKind('page', 'text/html; charset=utf-8')).toBe('page')
    expect(endpointKind('page', 'application/json')).toBe('api')
    expect(endpointKind('page', undefined)).toBeNull()
    expect(endpointKind('other', 'image/png')).toBeNull()
    expect(endpointKind('graphql', 'text/html')).toBe('graphql')
  })

  it('builds an http(s) address only', () => {
    expect(endpointUrl('https://shop.example.com', '/a/b?x=1')).toBe(
      'https://shop.example.com/a/b?x=1'
    )
    expect(endpointUrl('javascript:alert(1)', '/a')).toBeNull()
    expect(endpointUrl('https://shop.example.com', '//evil.example.org/x')).toBe(
      'https://evil.example.org/x'
    )
    expect(endpointUrl(undefined, '/a')).toBeNull()
  })

  it('filters the same path by its hash and names it in the chip', () => {
    expect(samePathHref('abc', '/actuator/health')).toBe(
      '/attack-surface/web?tab=endpoints&path_hash=abc&path=%2Factuator%2Fhealth'
    )
  })
})
