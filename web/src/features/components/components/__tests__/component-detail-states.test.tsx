import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

type R = Record<string, unknown>
const s: {
  detail: R
  versions: R
  usages: R
  vulns: R
  paths: R
  graph: R
  usageCalls: R[]
  vulnCalls: R[]
} = {
  detail: {},
  versions: {},
  usages: {},
  vulns: {},
  paths: {},
  graph: {},
  usageCalls: [],
  vulnCalls: [],
}
const mutate = vi.fn()

const pkg = {
  id: 'p1',
  name: 'lodash',
  ecosystem: 'npm',
  purl: 'pkg:npm/lodash',
  global: true,
  licenses: [],
  kev: 0,
  fix_available: false,
  risk_score: 10,
  open_vulnerabilities: 1,
  open_findings: 1,
  license_violations: 0,
  not_in_use_findings: 0,
  versions_in_use: 2,
  assets: 1,
  direct_links: 1,
  transitive_links: 0,
  vulnerabilities: { critical: 0, high: 1, medium: 0, low: 0 },
}
const usage = {
  id: 'u1',
  asset_id: 'a1',
  asset_name: 'web-app',
  asset_type: 'repository',
  version_id: 'v1',
  version: '4.17.0',
  name: 'lodash',
  relationship: 'direct',
  scope: 'runtime',
  location: 'package.json',
  open_findings: 1,
  licenses: [],
}
const vuln = (over: R) => ({
  vulnerability_id: 'vuln-1',
  cve_id: 'CVE-2020-1',
  title: 'Prototype pollution',
  severity: 'high',
  in_cisa_kev: false,
  fixed_versions: [],
  affected_versions: [],
  affected_assets_count: 1,
  open_finding_count: 1,
  total_finding_count: 1,
  ...over,
})

vi.mock('../../api/hooks', () => ({
  useComponent: () => ({ data: pkg, error: undefined, isLoading: false, mutate, ...s.detail }),
  useComponentVersions: () => ({
    versions: [],
    error: undefined,
    isLoading: false,
    mutate,
    ...s.versions,
  }),
  useComponentUsages: (_id: string, params: R) => {
    s.usageCalls.push(params)
    return { data: undefined, error: undefined, isLoading: false, mutate, ...s.usages }
  },
  useComponentVulnerabilities: (_id: string, params: R) => {
    s.vulnCalls.push(params)
    return { data: undefined, error: undefined, isLoading: false, mutate, ...s.vulns }
  },
  useDependencyPaths: () => ({ paths: [], error: undefined, isLoading: false, mutate, ...s.paths }),
  useDependencyGraph: () => ({
    graph: undefined,
    error: undefined,
    isLoading: false,
    mutate,
    ...s.graph,
  }),
}))
const crumb = vi.hoisted(() => ({ title: vi.fn() }))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
  useBreadcrumbTitle: crumb.title,
}))
vi.mock('../vex-statements-panel', () => ({ VexStatementsPanel: () => null }))
vi.mock('../dependency-graph', () => ({ DependencyGraphView: () => <div>graph</div> }))

import { ComponentDetailView } from '../component-detail-view'

beforeEach(() => {
  s.detail = {}
  s.versions = {}
  s.usages = {}
  s.vulns = {}
  s.paths = {}
  s.graph = {}
  s.usageCalls = []
  s.vulnCalls = []
  mutate.mockClear()
  window.history.replaceState(null, '', '/components/p1')
})

describe('component detail states', () => {
  it('offers a retry and the way back when the package cannot be read', async () => {
    s.detail = { data: undefined, error: new Error('boom') }
    render(<ComponentDetailView id="p1" />)
    expect(screen.getByText(/couldn't load the component/i)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'All components' })).toHaveAttribute(
      'href',
      '/components'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(mutate).toHaveBeenCalled()
  })

  // UX-068: the breadcrumb ends with the package's name, not "Details".
  it('names the package in the breadcrumb', () => {
    render(<ComponentDetailView id="p1" />)
    expect(crumb.title).toHaveBeenCalledWith('lodash')
  })

  it('shows the fix mark in the header only when there is a fix, never a lone dash', () => {
    s.detail = { data: { ...pkg, licenses: ['MIT'], fix_available: false } }
    const { container, unmount } = render(<ComponentDetailView id="p1" />)
    const header = screen.getByText('pkg:npm/lodash').parentElement as HTMLElement
    expect(container).toContainElement(header)
    expect(header).toHaveTextContent('MIT')
    expect(header).not.toHaveTextContent('\u2014')
    expect(header).not.toHaveTextContent('Fix available')
    unmount()

    s.detail = { data: { ...pkg, fix_available: true } }
    render(<ComponentDetailView id="p1" />)
    expect(screen.getByText('pkg:npm/lodash').parentElement).toHaveTextContent('Fix available')
  })

  it('shows an error with retry on the Versions tab, then an empty state', async () => {
    s.versions = { error: new Error('boom') }
    const { unmount } = render(<ComponentDetailView id="p1" />)
    expect(screen.getByText(/couldn't load the versions/i)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(mutate).toHaveBeenCalled()
    unmount()
    s.versions = {}
    render(<ComponentDetailView id="p1" />)
    expect(screen.getByText('No versions in use')).toBeInTheDocument()
  })

  it('says what the upgrade advice is based on, only when there is advice', () => {
    const v = {
      id: 'v1',
      version: '1.2.0',
      assets: 1,
      vulnerabilities: { critical: 0, high: 1, medium: 0, low: 0 },
      kev: 0,
      open_vulnerabilities: 1,
      open_findings: 1,
      fixed_versions: ['1.2.1'],
      licenses: [],
      upgrade: { version: '1.2.1', breaking: false, complete: true, open: 1, fixes: 1 },
    }
    const basis = /published, not on affected version ranges/
    s.versions = { versions: [v] }
    const { unmount } = render(<ComponentDetailView id="p1" />)
    expect(screen.getByText(basis)).toBeInTheDocument()
    unmount()
    s.versions = { versions: [{ ...v, upgrade: undefined }] }
    render(<ComponentDetailView id="p1" />)
    expect(screen.queryByText(basis)).not.toBeInTheDocument()
  })

  it('reads the Where used version from the URL and shows an error or empty state', () => {
    window.history.replaceState(null, '', '/components/p1?tab=assets&version=v9')
    s.usages = { error: new Error('boom') }
    const { unmount } = render(<ComponentDetailView id="p1" />)
    expect(s.usageCalls.at(-1)).toMatchObject({ version_id: 'v9', page: 1 })
    expect(screen.getByText(/couldn't load where this package is used/i)).toBeInTheDocument()
    unmount()
    s.usages = { data: { data: [], total: 0 } }
    render(<ComponentDetailView id="p1" />)
    expect(screen.getByText('Not used on any asset you can see')).toBeInTheDocument()
  })

  it.each([
    ['direct', 'runtime', /^Declared directly by the project/, 'Runtime'],
    ['transitive', 'development', /^Brought in by another package/, 'Development'],
    ['unknown', undefined, /^Unknown: the report does not say/, 'Unknown'],
  ])(
    'says how a %s package without a recorded path got here',
    async (relationship, scope, text, scopeText) => {
      window.history.replaceState(null, '', '/components/p1?tab=assets')
      s.usages = { data: { data: [{ ...usage, relationship, scope }], total: 1 } }
      s.paths = { paths: [] }
      render(<ComponentDetailView id="p1" />)
      expect(screen.getAllByRole('cell', { name: scopeText }).length).toBeGreaterThan(0)
      await userEvent.click(screen.getByRole('button', { name: /how this package is brought in/i }))
      expect(screen.getByText(text)).toBeInTheDocument()
      if (relationship !== 'direct') expect(screen.queryByText(/Declared directly/)).toBeNull()
    }
  )

  it('shows an error in the dependency graph dialog instead of loading forever', async () => {
    window.history.replaceState(null, '', '/components/p1?tab=assets')
    s.usages = { data: { data: [usage], total: 1 } }
    s.graph = { error: new Error('boom') }
    render(<ComponentDetailView id="p1" />)
    await userEvent.click(screen.getByRole('button', { name: /graph/i }))
    expect(await screen.findByText(/couldn't load the dependency graph/i)).toBeInTheDocument()
  })

  it('links a vulnerability by id, and uses plain text when there is nothing to link', () => {
    window.history.replaceState(null, '', '/components/p1?tab=vulnerabilities')
    s.vulns = {
      data: {
        data: [
          vuln({}),
          vuln({ vulnerability_id: '', cve_id: '', title: 'Title only' }),
          vuln({ vulnerability_id: 'vuln-3', cve_id: '', title: 'GHSA-xxxx' }),
        ],
        total: 3,
      },
    }
    render(<ComponentDetailView id="p1" />)
    expect(screen.getByRole('link', { name: 'CVE-2020-1' })).toHaveAttribute(
      'href',
      '/findings?vulnerability_id=vuln-1'
    )
    expect(screen.getByRole('link', { name: 'GHSA-xxxx' })).toHaveAttribute(
      'href',
      '/findings?vulnerability_id=vuln-3'
    )
    expect(screen.getByText('Title only').closest('a')).toBeNull()
  })

  it('returns to page 1 when Include closed findings changes', async () => {
    window.history.replaceState(null, '', '/components/p1?tab=vulnerabilities')
    s.vulns = { data: { data: [vuln({})], total: 80 } }
    render(<ComponentDetailView id="p1" />)
    await userEvent.click(screen.getByRole('button', { name: /next/i }))
    expect(s.vulnCalls.at(-1)).toMatchObject({ page: 2 })
    await userEvent.click(screen.getByRole('checkbox', { name: /include closed findings/i }))
    expect(s.vulnCalls.at(-1)).toMatchObject({ page: 1, include_resolved: true })
  })

  it('shows findings on assets that no longer use the package apart from the figures', () => {
    window.history.replaceState(null, '', '/components/p1?tab=vulnerabilities')
    pkg.not_in_use_findings = 2
    pkg.license_violations = 1
    s.vulns = {
      data: {
        data: [
          vuln({
            vulnerability_id: '',
            cve_id: '',
            advisory_id: 'GHSA-1',
            open_finding_count: 0,
            not_in_use_findings: 2,
          }),
        ],
        total: 1,
      },
    }
    render(<ComponentDetailView id="p1" />)
    const said = /still open on assets that no longer use this package/
    expect(screen.getByRole('button', { name: said })).toBeInTheDocument()
    expect(screen.getAllByText(said)).toHaveLength(2)
    expect(screen.getByText('GHSA-1')).toBeInTheDocument()
    expect(screen.getByText('Against license rules')).toBeInTheDocument()
    pkg.not_in_use_findings = 0
    pkg.license_violations = 0
  })

  it('links the open findings of a use to that list', () => {
    window.history.replaceState(null, '', '/components/p1?tab=assets')
    s.usages = { data: { data: [usage], total: 1, total_pages: 1 } }
    render(<ComponentDetailView id="p1" />)
    const href = screen
      .getByRole('link', { name: '1 open finding on web-app' })
      .getAttribute('href')!
    const q = new URL(href, 'http://localhost').searchParams
    expect(q.get('asset_id')).toBe('a1')
    expect(q.get('component_id')).toBe('v1')
    expect(q.get('status')).toBe('new,confirmed,in_progress,fix_applied')
    // The number leaves these out, so the list must too.
    expect(q.get('finding_type')).toBe('vulnerability')
    expect(q.get('verification_state_not')).toBe('held')
  })

  it('hides the Latest version tile when there is no package health data', () => {
    render(<ComponentDetailView id="p1" />)
    expect(screen.queryByText('Latest version')).not.toBeInTheDocument()
  })
})
