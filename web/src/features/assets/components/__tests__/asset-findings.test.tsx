import { describe, expect, it, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  data: undefined as unknown,
  error: undefined as Error | undefined,
  mutate: vi.fn(),
  filters: undefined as unknown,
  stats: undefined as unknown,
}))

vi.mock('@/features/findings/api/use-findings-api', () => ({
  useFindingsApi: (filters: unknown) => {
    state.filters = filters
    return { data: state.data, error: state.error, isLoading: false, mutate: state.mutate }
  },
  useFindingStatsApi: (_: unknown, config: { enabled: boolean }) => ({
    data: config.enabled ? state.stats : undefined,
  }),
}))

vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

import { AssetFindings } from '../asset-findings'

function finding(id: string, status: string, severity = 'high') {
  return {
    id,
    title: `Finding ${id}`,
    status,
    severity,
    finding_type: 'vulnerability',
    asset_id: 'a1',
  }
}

beforeEach(() => {
  state.data = undefined
  state.error = undefined
  state.mutate.mockReset()
})

describe('AssetFindings', () => {
  it('asks for open findings only', () => {
    state.data = { data: [finding('1', 'new')], total: 1 }
    render(<AssetFindings assetId="a1" findingCount={1} />)
    expect(state.filters).toMatchObject({ asset_id: 'a1', state: 'open' })
  })

  it('shows the findings of an out-of-scope asset, with a note and a link that lists them', () => {
    state.data = { data: [{ ...finding('1', 'new'), asset_out_of_scope: true }], total: 1 }
    render(<AssetFindings assetId="a1" findingCount={1} />)
    expect(state.filters).toMatchObject({ out_of_scope: 'include' })
    expect(screen.getByText('Finding 1')).toBeVisible()
    expect(screen.getByText('Asset out of scope')).toBeVisible()
    const href = screen.getByRole('link', { name: /View 1 open finding/ }).getAttribute('href')
    expect(href).toMatch(/out_of_scope=include/)
  })

  it('asks about an asset seen again, and leads a retired one to its exclusion', () => {
    const asset = { id: 'a1', name: 'old.example.com', out_of_scope_kind: 'retired_seen' }
    state.data = { data: [{ ...finding('1', 'new'), asset }], total: 1 }
    render(<AssetFindings assetId="a1" findingCount={1} />)
    expect(screen.getByText('Retired, but seen again')).toBeVisible()
    expect(screen.getByRole('link', { name: 'Open exclusions' })).toHaveAttribute(
      'href',
      '/scope?view=out&q=old.example.com'
    )
  })

  it('footer count and severity chips come from the asset, not the loaded page', () => {
    state.data = { data: [finding('1', 'new', 'low')], total: 1 }
    render(
      <AssetFindings assetId="a1" findingCount={120} severityCounts={{ critical: 7, high: 113 }} />
    )
    const viewOpen = screen.getByRole('link', { name: /View 120 open findings/ })
    // The same open set as the count, so the list shows that number.
    expect(viewOpen.getAttribute('href')).toMatch(
      /status=new%2Cconfirmed%2Cin_progress%2Cfix_applied/
    )
    expect(screen.getByText(/7 Critical/)).toBeInTheDocument()
    expect(screen.getByText(/113 High/)).toBeInTheDocument()
  })

  it('counts severities on the server when the asset carries no counts', () => {
    state.data = { data: [finding('1', 'new', 'low')], total: 90 }
    state.stats = { open_by_severity: { high: 60, low: 30 } }
    render(<AssetFindings assetId="a1" findingCount={90} />)
    expect(screen.getByText(/60 High/)).toBeInTheDocument()
    expect(screen.getByText(/30 Low/)).toBeInTheDocument()
  })

  it('shows the real status: a duplicate is not Resolved', () => {
    state.data = { data: [finding('1', 'duplicate')], total: 1 }
    render(<AssetFindings assetId="a1" findingCount={1} />)
    expect(screen.getByText('Duplicate')).toBeInTheDocument()
    expect(screen.queryByText('Resolved')).not.toBeInTheDocument()
  })

  it('names a version match CVE once on the meta line (its rule id is the CVE id)', () => {
    state.data = {
      data: [
        {
          ...finding('1', 'new', 'critical'),
          title: 'CVE-2026-0001 in PHP 7.4.33',
          cve_id: 'CVE-2026-0001',
          rule_id: 'cve-2026-0001',
          cvss_score: 9.2,
        },
      ],
      total: 1,
    }
    render(<AssetFindings assetId="a1" findingCount={1} />)
    expect(screen.getAllByText(/^CVE-2026-0001$/i)).toHaveLength(1)
    expect(screen.getByText('CVSS 9.2')).toBeInTheDocument()
  })

  it('keeps a rule id that differs from the CVE id', () => {
    state.data = {
      data: [{ ...finding('1', 'new'), cve_id: 'CVE-2026-0002', rule_id: 'php-cve-check' }],
      total: 1,
    }
    render(<AssetFindings assetId="a1" findingCount={1} />)
    expect(screen.getByText('CVE-2026-0002')).toBeInTheDocument()
    expect(screen.getByText('php-cve-check')).toBeInTheDocument()
  })

  it('a failed load shows an error with retry', () => {
    state.error = new Error('boom')
    render(<AssetFindings assetId="a1" />)
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(state.mutate).toHaveBeenCalled()
  })
})
