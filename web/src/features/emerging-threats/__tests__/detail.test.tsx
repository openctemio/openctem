import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { EmergingThreatDetailView } from '../components/emerging-threat-detail'
import { detail, host, service } from './fixtures'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  usePermissions: () => ({ can: () => true, permissions: [], isLoading: false }),
  useHasPermission: () => true,
}))
vi.mock('@/features/threat-intel/components/feed-freshness-banner', () => ({
  FeedDataAsOf: () => null,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/emerging-threats/a1',
  useSearchParams: () => new URLSearchParams(),
}))

const show = (over = {}) => {
  api.get.mockResolvedValue(
    detail({
      title: 'CVE-2026-1000 Widget',
      asset_groups: [
        { tier: 'confirmed', hosts: [host('web-01', [service('')], { asset_id: 'as1' })] },
      ],
      ...over,
    })
  )
  return render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <EmergingThreatDetailView id="a1" />
    </SWRConfig>
  )
}

describe('the page of a threat', () => {
  it('shows the hosts first, then the score and the exploit status', async () => {
    show()
    const hosts = await screen.findByRole('region', { name: 'Affected hosts' })
    for (const later of ['Score', 'Exploit status']) {
      expect(
        hosts.compareDocumentPosition(screen.getByText(later)) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy()
    }
  })

  it('names the CVE once in the header, with the product under it', async () => {
    const { container } = show({ product: 'Widget', product_count: 1 })
    await screen.findByRole('heading', { name: 'CVE-2026-1000' })
    expect(container.textContent).not.toContain('CVE-2026-1000 Widget')
    expect(screen.getAllByText('Widget').length).toBeGreaterThan(0)
  })

  it('says "Likely", not "Confirmed", when no host is confirmed', async () => {
    show({ confirmed_hosts: 0, likely_hosts: 2 })
    await screen.findByRole('heading', { name: 'CVE-2026-1000' })
    expect(screen.getByText('Likely')).toBeInTheDocument()
    expect(screen.queryByText('Confirmed')).toBeNull()
  })

  it("keeps an advisory's own title", async () => {
    show({ vuln_id: 'OCA-2026-0001', title: 'Edge gateway takeover' })
    expect(await screen.findByText('Edge gateway takeover')).toBeInTheDocument()
  })
})
