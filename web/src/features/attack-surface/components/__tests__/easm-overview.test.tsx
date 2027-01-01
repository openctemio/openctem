/**
 * The overview's middle row (research/353 D4): what to fix first, each row
 * opening its asset, and whether discovery keeps up, with the decisions as
 * the next step and the monitoring settings in a drawer.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import { EASMOverview, exposureTypeLabel } from '../easm-overview'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('../easm-monitoring-card', () => ({
  EASMMonitoringCard: () => <div data-testid="monitoring-card" />,
}))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return { ...actual, usePermissions: () => ({ can: () => true }), useCanMutate: () => true }
})

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const summary = {
  surface: { total: 42, by_type: { subdomain: 40, domain: 2 }, exposed_services: 3 },
  attribution: {
    confirmed: 30,
    legacy: 20,
    needs_review: 12,
    candidate: 0,
    dependency: 0,
    monitor_only: 0,
    rejected: 0,
  },
  new: { last_7_days: 5, last_30_days: 9 },
  exposures: { open: 7, by_severity: { high: 1, info: 6 }, by_type: [] },
  top_risks: [
    {
      id: 'e1',
      type: 'dangling_cname',
      severity: 'high',
      title: 'Dangling CNAME: old.acme.com',
      asset_id: '0198f0e2-3333-7000-8000-000000000003',
      asset_name: 'old.acme.com',
      last_seen: '2026-10-02T00:00:00Z',
    },
  ],
  monitoring: { ct_domains_watched: 4, ct_failing: 1, ct_never_succeeded: 0 },
}

beforeEach(() => api.get.mockReset())

describe('EASMOverview', () => {
  it('lists what to fix first, each opening the asset it is on', async () => {
    api.get.mockResolvedValue(summary)
    wrap(<EASMOverview />)
    expect(await screen.findByText('Dangling CNAME: old.acme.com')).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledWith('/api/v1/easm/summary')
    // One request feeds both cards.
    expect(api.get).toHaveBeenCalledTimes(1)
    expect(screen.getByText('Dangling CNAME')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'old.acme.com' })).toHaveAttribute(
      'href',
      '/assets/0198f0e2-3333-7000-8000-000000000003'
    )
    // The list holds every exposure, not only the 7 external ones: no count
    // on the link, so the two numbers never disagree.
    expect(screen.getByRole('link', { name: 'All exposures' })).toHaveAttribute(
      'href',
      '/attack-surface/exposures?surface=true&monitoring=all'
    )
    expect(screen.queryByRole('link', { name: /All 7 open/ })).toBeNull()
  })

  it('shows whether discovery keeps up, with the decisions as the next step', async () => {
    api.get.mockResolvedValue(summary)
    wrap(<EASMOverview />)
    const health = await screen.findByTestId('easm-discovery-health')
    await within(health).findByText('Found, not yet decided')
    expect(within(health).getByText('12')).toBeInTheDocument()
    expect(within(health).getByText('1 failing')).toBeInTheDocument()
    expect(within(health).getByRole('link', { name: 'Decide 12' })).toHaveAttribute(
      'href',
      '/attack-surface/review'
    )
  })

  it('does not say "No open external risks" while no external asset is known', async () => {
    api.get.mockResolvedValue({
      ...summary,
      surface: { total: 0, by_type: {}, exposed_services: 0 },
      top_risks: [],
    })
    wrap(<EASMOverview />)
    expect(await screen.findByText('No external assets yet')).toBeInTheDocument()
    expect(screen.queryByText('No open external risks')).toBeNull()
  })

  it('opens the monitoring settings in a drawer, not inline', async () => {
    api.get.mockResolvedValue(summary)
    wrap(<EASMOverview />)
    const health = await screen.findByTestId('easm-discovery-health')
    await within(health).findByText('Found, not yet decided')
    expect(screen.queryByRole('dialog')).toBeNull()
    await userEvent.click(within(health).getByRole('button', { name: 'Monitoring settings' }))
    expect(await screen.findByRole('dialog', { name: 'Monitoring settings' })).toBeInTheDocument()
  })

  it('shows the empty state when nothing is open, and no decide button with nothing waiting', async () => {
    api.get.mockResolvedValue({
      ...summary,
      top_risks: [],
      exposures: { open: 0 },
      attribution: { ...summary.attribution, needs_review: 0 },
    })
    wrap(<EASMOverview />)
    expect(await screen.findByText('No open external risks')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'All exposures' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /^Decide/ })).toBeNull()
  })

  it('labels exposure types in words', () => {
    expect(exposureTypeLabel('email_security_weak')).toBe('Weak email security')
    expect(exposureTypeLabel('bucket_public')).toBe('Bucket Public')
    expect(exposureTypeLabel('not_a_type')).toBe('not a type')
  })

  it('translates a type that has no label of its own', () => {
    const t = (key: string, fallback?: string) =>
      key === 'exposures.eventType.ssl_issue' ? 'Sự cố TLS' : (fallback ?? key)
    expect(exposureTypeLabel('ssl_issue', t)).toBe('Sự cố TLS')
  })

  it('says how many exposures wait for review, with the queue one link away', async () => {
    api.get.mockResolvedValue({
      ...summary,
      exposures: { ...summary.exposures, waiting_review: 3 },
    })
    wrap(<EASMOverview />)
    expect(
      await screen.findByRole('link', {
        name: '3 more exposures on assets waiting for review',
      })
    ).toHaveAttribute('href', '/attack-surface/review')
  })

  it('shows the same issue on many assets as one row, the rest one link away', async () => {
    api.get.mockResolvedValue({
      ...summary,
      top_risks: [
        {
          id: 'r1',
          type: 'risky_service_exposed',
          severity: 'critical',
          title: 'Redis reachable from the internet without authentication (port 6379/tcp)',
          asset_id: '0198f0e2-3333-7000-8000-000000000009',
          asset_name: '198.51.100.50:6379:tcp',
          last_seen: '2026-10-02T00:00:00Z',
          count: 10,
          assets: 10,
        },
      ],
    })
    wrap(<EASMOverview />)
    const card = await screen.findByTestId('easm-fix-first')
    expect(
      await within(card).findAllByText(
        'Redis reachable from the internet without authentication (port 6379/tcp)'
      )
    ).toHaveLength(1)
    expect(within(card).getByRole('link', { name: '+9 more' })).toHaveAttribute(
      'href',
      '/attack-surface/exposures?surface=true&monitoring=all&q=Redis%20reachable%20from%20the%20internet%20without%20authentication%20(port%206379%2Ftcp)'
    )
  })
})
