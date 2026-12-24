/**
 * Asset coverage (RFC-093): one line per capability with its state, the
 * reason it was skipped and when it last ran; gaps flagged; nothing fetched
 * without assets:read.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import { AssetCoverageSection } from '../asset-coverage-section'
import type { AssetCoverage } from '../../lib/asset-coverage'

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), del: vi.fn(), post: vi.fn() }))
vi.mock('@/lib/api/client', () => api)

let perms: string[] = []
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return { ...actual, usePermissions: () => ({ can: (p: string) => perms.includes(p) }) }
})

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const coverage: AssetCoverage = {
  asset_id: 'a1',
  gaps: 1,
  entries: [
    {
      capability: 'probe.http',
      state: 'covered',
      gap: false,
      last_success_at: new Date().toISOString(),
      last_outcome: 'no_output',
    },
    { capability: 'scan.ports', state: 'blocked', gap: false, reason: 'shared_network' },
    {
      capability: 'vuln.templates',
      state: 'failed',
      gap: true,
      last_error: 'sensor unreachable',
      fail_streak: 3,
    },
    { capability: 'resolve.dns', state: 'not_applicable', gap: false, reason: 'resolves' },
    {
      capability: 'lookup.rdap',
      state: 'covered',
      gap: false,
      last_success_at: new Date().toISOString(),
      last_outcome: 'no_answer',
    },
    { capability: 'lookup.asn', state: 'blocked', gap: false, reason: 'unresolvable' },
    { capability: 'discover.subdomains', state: 'paused', gap: false, reason: 'not_claimed' },
  ],
}

describe('AssetCoverageSection', () => {
  beforeEach(() => {
    api.get.mockReset()
    perms = ['assets:read']
  })

  it('explains each capability: state, reason, last run, gaps', async () => {
    api.get.mockResolvedValue(coverage)
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(await screen.findByText('HTTP probe')).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledWith('/api/v1/assets/a1/coverage')
    expect(screen.getByText('1 gap')).toBeInTheDocument()
    expect(screen.getByText(/found nothing/)).toBeInTheDocument()
    expect(screen.getByText(/shared or CDN network/)).toBeInTheDocument()
    expect(screen.getByText('sensor unreachable')).toBeInTheDocument()
    expect(screen.getByText('Gap')).toBeInTheDocument()
    expect(screen.getAllByText('Blocked')).toHaveLength(2)
    expect(screen.getByText(/^.*the name does not resolve$/)).toBeInTheDocument()
    expect(screen.getByText(/the name has no DNS answer; checked again later/)).toBeInTheDocument()
    expect(screen.getByText(/the name does not resolve; checked again later/)).toBeInTheDocument()
    expect(screen.getByText(/no sensor took its last runs/)).toBeInTheDocument()
  })

  it('shows a platform-side failure as not checked, never as the asset failing', async () => {
    api.get.mockResolvedValue({
      asset_id: 'a1',
      gaps: 0,
      entries: [
        {
          capability: 'scan.ports',
          state: 'failed',
          gap: false,
          last_outcome: 'not_dispatched',
          last_error: 'no task of the run carried this target',
          platform_side: true,
        },
        {
          capability: 'probe.http',
          state: 'failed',
          gap: false,
          last_outcome: 'edge_blocked',
          last_error: 'blocked by the edge',
        },
      ],
    } as AssetCoverage)
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(await screen.findByText('Not checked')).toBeInTheDocument()
    expect(screen.getByText(/says nothing about the asset/)).toBeInTheDocument()
    expect(screen.getByText('no task of the run carried this target')).not.toHaveClass(
      'text-destructive'
    )
    // An observation of the target still reads as failed.
    expect(screen.getByText('Failed')).toBeInTheDocument()
    expect(screen.getByText('blocked by the edge')).toHaveClass('text-destructive')
  })

  it('says that a private name server is not asked, instead of calling the check failed', async () => {
    api.get.mockResolvedValue({
      asset_id: 'a1',
      gaps: 0,
      entries: [
        {
          capability: 'dns.dangling',
          state: 'failed',
          reason: 'private_name_server',
          gap: false,
          last_outcome: 'private_name_server',
          last_error: 'ns1.example.com',
          platform_side: true,
        },
      ],
    } as AssetCoverage)
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(await screen.findByText('Not checked')).toBeInTheDocument()
    expect(screen.getByText(/a private address, which is never asked/)).toBeInTheDocument()
    expect(screen.getByText('ns1.example.com')).toBeInTheDocument()
  })

  it('says why a name of an internal zone is not checked', async () => {
    api.get.mockResolvedValue({
      asset_id: 'a1',
      gaps: 0,
      entries: [
        {
          capability: 'dns.dangling',
          state: 'failed',
          reason: 'internal_domain',
          gap: false,
          last_outcome: 'internal_domain',
          platform_side: true,
        },
      ],
    } as AssetCoverage)
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(await screen.findByText('Not checked')).toBeInTheDocument()
    expect(screen.getByText(/not a public domain/)).toBeInTheDocument()
  })

  it('says a silent target is unreachable from your sensors, naming your own zone when sent', async () => {
    api.get.mockResolvedValue({
      asset_id: 'a1',
      gaps: 0,
      entries: [
        { capability: 'resolve.dns', state: 'paused', gap: false, reason: 'unreachable' },
        {
          capability: 'probe.http',
          state: 'paused',
          gap: false,
          reason: 'timeout',
          unreached_from: 'dmz-1',
        },
      ],
    })
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(
      await screen.findByText(/unreachable from your sensors: the target did not answer/)
    ).toBeInTheDocument()
    expect(screen.getByText(/unreachable from dmz-1: the target timed out/)).toBeInTheDocument()
  })

  it('says when nothing is scanned automatically', async () => {
    api.get.mockResolvedValue({ asset_id: 'a1', gaps: 0, entries: [] })
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(
      await screen.findByText('Nothing is scanned automatically for this kind of asset')
    ).toBeInTheDocument()
  })

  it('fetches nothing without assets:read', () => {
    perms = []
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(api.get).not.toHaveBeenCalled()
  })

  it('reads an edge answer or a rate limit as not covered, with the vendor and the fixes', async () => {
    api.get.mockResolvedValue({
      asset_id: 'a1',
      gaps: 1,
      entries: [
        {
          capability: 'probe.http',
          state: 'failed',
          gap: true,
          last_outcome: 'edge_blocked',
          last_edge_vendor: 'datadome',
        },
        { capability: 'scan.ports', state: 'failed', gap: false, last_outcome: 'rate_limited' },
        {
          capability: 'vuln.templates',
          state: 'failed',
          gap: false,
          last_outcome: 'edge_challenged',
        },
      ],
    } as AssetCoverage)
    wrap(<AssetCoverageSection assetId="a1" />)
    expect(
      await screen.findByText('Not covered: stopped by edge protection (datadome)')
    ).toBeInTheDocument()
    expect(screen.getByText('Not covered: rate limited')).toBeInTheDocument()
    expect(screen.getByText('Not covered: challenged by edge protection')).toBeInTheDocument()
    // Never read as clean or covered.
    expect(screen.queryByText('Covered')).not.toBeInTheDocument()
    const hrefs = screen.getAllByRole('link').map((a) => a.getAttribute('href'))
    expect(hrefs).toContain('/settings/scanning/proxies#scanner-addresses')
    expect(hrefs).toContain('/settings/scanning/tool-defaults')
    expect(screen.getAllByTestId('edge-gap-fixes')).toHaveLength(3)
  })
})
