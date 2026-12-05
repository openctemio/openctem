import { render, screen, within } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { describe, expect, it, vi } from 'vitest'
import type { ReactNode } from 'react'

import { TooltipProvider } from '@/components/ui/tooltip'

import type { Asset } from '../../../types'
import { AssetTechnologiesSection } from '../asset-technologies-section'
import { AssetTechnologiesTab } from '../asset-technologies-tab'
import { TechnologiesByCategory, groupByCategory } from '../technologies-by-category'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

const wrap = (ui: ReactNode) =>
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <TooltipProvider>{ui}</TooltipProvider>
    </SWRConfig>
  )

const TECHS = [
  { name: 'Vercel', category: 'hosting' as const },
  { name: 'nginx', version: '1.25.3', category: 'web_server' as const },
  { name: 'HSTS', category: 'security_header' as const },
  { name: 'Next.js', version: '13.4.1', category: 'framework' as const },
  { name: 'Apache', category: 'web_server' as const },
]

describe('technologies by category', () => {
  it('groups in display order and sorts names', () => {
    const groups = groupByCategory(TECHS)
    expect(groups.map((g) => g.category)).toEqual([
      'web_server',
      'framework',
      'hosting',
      'security_header',
    ])
    expect(groups[0].items.map((i) => i.name)).toEqual(['Apache', 'nginx'])
  })

  it('renders one labelled row per category with versioned chips', () => {
    wrap(<TechnologiesByCategory technologies={TECHS} />)
    expect(screen.getByText('Web servers')).toBeInTheDocument()
    expect(screen.getByText('Hosting and PaaS')).toBeInTheDocument()
    expect(screen.getByText('Security headers')).toBeInTheDocument()
    expect(screen.getByText('nginx 1.25.3')).toBeInTheDocument()
    expect(screen.getByText('Vercel')).toBeInTheDocument()
  })

  it('renders scanner text as text', () => {
    const { container } = wrap(
      <TechnologiesByCategory
        technologies={[{ name: '<img src=x onerror=alert(1)>', category: 'other' }]}
      />
    )
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
  })
})

describe('AssetTechnologiesSection', () => {
  it('is hidden when nothing was detected and fetches nothing', () => {
    api.get.mockClear()
    const { container } = wrap(<AssetTechnologiesSection asset={{ id: 'a1' } as Asset} />)
    expect(container).toBeEmptyDOMElement()
    expect(api.get).not.toHaveBeenCalled()
  })

  it('shows the embedded technologies with a count', async () => {
    api.get.mockResolvedValue({ data: [] })
    wrap(<AssetTechnologiesSection asset={{ id: 'a1', technologies: TECHS } as Asset} />)
    const section = screen.getByRole('region', { name: /Technologies/ })
    expect(within(section).getByText('5')).toBeInTheDocument()
    expect(within(section).getByText('Next.js 13.4.1')).toBeInTheDocument()
  })
})

describe('AssetTechnologiesTab', () => {
  it('lists every technology with confidence, source and sightings', async () => {
    api.get.mockResolvedValue({
      data: [
        {
          name: 'nginx',
          version: '1.25.3',
          category: 'web_server',
          kind: 'software',
          confidence: 80,
          source: 'httpx',
          first_seen_at: '2026-10-01T00:00:00Z',
          last_seen_at: '2026-10-15T00:00:00Z',
        },
      ],
    })
    wrap(<AssetTechnologiesTab assetId="a1" />)
    expect(await screen.findByText('nginx')).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledWith('/api/v1/assets/a1/technologies')
    expect(screen.getByText('Confidence 80')).toBeInTheDocument()
    expect(screen.getByText('Source: HTTP probe (httpx)')).toBeInTheDocument()
    // One metadata line in one size under the name (research/244): the name is
    // never squeezed beside it.
    const line = screen.getByText('Source: HTTP probe (httpx)').closest('[data-slot=meta-line]')
    expect(line).toHaveClass('text-meta')
    expect(line?.textContent).toMatch(/First seen .*Last seen/)
    expect(screen.getByText('nginx').closest('[data-slot=list-item]')).toContainElement(
      line as HTMLElement
    )
    expect(screen.getByRole('region', { name: 'Web servers' })).toBeInTheDocument()
  })

  it('explains what technologies are when there are none', async () => {
    api.get.mockResolvedValue({ data: [] })
    wrap(<AssetTechnologiesTab assetId="a1" />)
    expect(await screen.findByText('No technologies detected')).toBeInTheDocument()
  })

  it('links a technology to the open findings matched on its software', async () => {
    api.get.mockResolvedValue({
      data: [
        {
          name: 'PHP',
          version: '7.4.33',
          category: 'language',
          kind: 'software',
          confidence: 0,
          source: 'httpx',
          first_seen_at: '2026-10-27T00:00:00Z',
          last_seen_at: '2026-10-27T00:00:00Z',
          still_reported: false,
          open_findings: 10,
          finding_component_ids: ['v-1'],
          finding_versions: ['7.4.33'],
        },
        {
          name: 'nginx',
          category: 'web_server',
          kind: 'software',
          confidence: 0,
          source: 'httpx',
          first_seen_at: '2026-10-27T00:00:00Z',
          last_seen_at: '2026-11-09T00:00:00Z',
          still_reported: true,
        },
      ],
    })
    wrap(<AssetTechnologiesTab assetId="a1" />)
    const link = await screen.findByRole('link', { name: '10 open findings' })
    const href = new URL(link.getAttribute('href') ?? '', 'http://x')
    expect(href.pathname).toBe('/findings')
    expect(href.searchParams.get('asset_id')).toBe('a1')
    expect(href.searchParams.get('component_id')).toBe('v-1')
    expect(href.searchParams.get('status')).toBe('new,confirmed,in_progress,fix_applied')
    // Same version as shown: no "matched on version" note.
    expect(screen.queryByText(/matched on version/)).not.toBeInTheDocument()
    // The latest scan no longer reported PHP: said, not hidden.
    expect(screen.getAllByText('Not in the latest scan')).toHaveLength(1)
    expect(screen.getAllByText('Source: HTTP probe (httpx)')).toHaveLength(2)
  })

  it('names software a service banner found', async () => {
    api.get.mockResolvedValue({
      data: [
        {
          name: 'Apache HTTP Server',
          version: '2.4.41',
          category: 'web_server',
          kind: 'software',
          confidence: 0,
          source: 'software:service',
          first_seen_at: '2026-10-27T00:00:00Z',
          last_seen_at: '2026-10-27T00:00:00Z',
          still_reported: false,
          open_findings: 2,
          finding_component_ids: ['v-2', 'v-3'],
          finding_versions: ['2.4.41', '2.4.40'],
        },
      ],
    })
    wrap(<AssetTechnologiesTab assetId="a1" />)
    expect(await screen.findByText('Source: Service banner')).toBeInTheDocument()
    expect(screen.getByText('(matched on version 2.4.40)')).toBeInTheDocument()
    const link = screen.getByRole('link', { name: '2 open findings' })
    expect(
      new URL(link.getAttribute('href') ?? '', 'http://x').searchParams.get('component_id')
    ).toBe('v-2,v-3')
  })
})
