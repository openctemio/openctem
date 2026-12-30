/**
 * A pinned page is also a row of the tree, which holds its fill, so the pin
 * mirrors the current page unfilled. A pinned view has no row of its own and is
 * filled.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { usePathname } from 'next/navigation'
import { SidebarProvider } from '@/components/ui/sidebar'
import { sidebarData } from '@/config/sidebar-data'
import type { NavPin } from '@/features/nav-pins/api/use-nav-pins'
import { NavPinned } from '../nav-pinned'

let pins: NavPin[] = []
let search = ''

vi.mock('@/features/nav-pins/api/use-nav-pins', () => ({
  useNavPins: () => ({
    pins,
    includeInformational: false,
    isPinned: () => true,
    toggle: vi.fn(),
  }),
}))

vi.mock('@/hooks/use-url-param', () => ({
  useUrlParams: () => new URLSearchParams(search),
}))

function renderPins() {
  return render(
    <SidebarProvider defaultOpen>
      <NavPinned groups={sidebarData.navGroups} />
    </SidebarProvider>
  )
}

describe('NavPinned current row', () => {
  beforeEach(() => {
    search = ''
  })

  it('a pinned page on its own page is current but not filled', () => {
    vi.mocked(usePathname).mockReturnValue('/findings')
    pins = [{ kind: 'page', ref: '/findings' }]
    renderPins()
    const link = screen.getByRole('link', { name: /findings/i })
    expect(link).toHaveAttribute('aria-current', 'page')
    expect(link).toHaveAttribute('data-active', 'false')
    expect(link).toHaveAttribute('data-current', 'true')
  })

  it('a pinned saved view on its own list is the filled row', () => {
    vi.mocked(usePathname).mockReturnValue('/findings')
    search = 'view=abc'
    pins = [{ kind: 'saved_view', ref: 'abc', name: 'Night shift' }]
    renderPins()
    const link = screen.getByRole('link', { name: /night shift/i })
    expect(link).toHaveAttribute('data-active', 'true')
    expect(link).not.toHaveAttribute('data-current')
  })

  it('a pinned built-in view on its own list is the filled row', () => {
    vi.mocked(usePathname).mockReturnValue('/findings')
    search = 'state=closed'
    pins = [{ kind: 'quick_view', ref: 'closed', params: 'state=closed', count: 3 }]
    renderPins()
    expect(screen.getByRole('link', { name: /^Closed/ })).toHaveAttribute('data-active', 'true')
  })

  it('puts a pinned SLA breached above zero in the error colour, and no other count', () => {
    vi.mocked(usePathname).mockReturnValue('/')
    pins = [
      { kind: 'quick_view', ref: 'sla_breached', params: 'sla_status=overdue', count: 7 },
      { kind: 'quick_view', ref: 'my_queue', params: 'related_to=me', count: 4 },
    ]
    renderPins()
    expect(screen.getByText('7')).toHaveClass('text-destructive')
    expect(screen.getByText('4')).not.toHaveClass('text-destructive')
  })

  // The params the API sends for each view, and the link a pin made before the
  // views moved into the page still opens.
  it.each([
    ['active', 'state=open', '/findings?state=open'],
    ['needs_triage', 'status=new', '/findings?status=new&state=all'],
    ['my_queue', 'state=open&related_to=me', '/findings?state=open&related_to=me'],
    [
      'sla_breached',
      'state=open&sla_status=overdue,exceeded',
      '/findings?state=open&sla_status=overdue%2Cexceeded',
    ],
    ['pending_approval', 'pending_approval=true', '/findings/approvals'],
    [
      'accepted_expiring',
      'status=accepted&acceptance_expires_at_lte=P30D',
      '/findings?status=accepted&acceptance_expires_at_lte=P30D&state=all',
    ],
    ['closed', 'state=closed', '/findings?state=closed'],
  ])('a pin of %s opens its view', (ref, params, href) => {
    vi.mocked(usePathname).mockReturnValue('/')
    pins = [{ kind: 'quick_view', ref, params, count: 1 }]
    renderPins()
    expect(document.querySelector('[data-slot="nav-pinned-item"] a')).toHaveAttribute('href', href)
  })

  it('a pin of a page that moved shows the page it moved to, once', () => {
    vi.mocked(usePathname).mockReturnValue('/assets')
    pins = [{ kind: 'page', ref: '/exposure-chains' }]
    const { unmount } = renderPins()
    expect(screen.getByRole('link', { name: 'Attack paths' })).toHaveAttribute(
      'href',
      '/attack-paths'
    )
    unmount()
    pins = [
      { kind: 'page', ref: '/exposure-chains' },
      { kind: 'page', ref: '/attack-paths' },
    ]
    renderPins()
    expect(screen.getAllByRole('link', { name: 'Attack paths' })).toHaveLength(1)
  })

  it('a pin elsewhere is neither filled nor current', () => {
    vi.mocked(usePathname).mockReturnValue('/assets')
    pins = [{ kind: 'page', ref: '/findings' }]
    renderPins()
    const link = screen.getByRole('link', { name: /findings/i })
    expect(link).toHaveAttribute('data-active', 'false')
    expect(link).not.toHaveAttribute('data-current')
  })
})
