import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

let tablet = true
vi.mock('@/hooks/use-mobile', async (orig) => ({
  ...(await orig<typeof import('@/hooks/use-mobile')>()),
  useIsMobile: () => false,
  useIsTablet: () => tablet,
}))
vi.mock('next/navigation', () => ({ usePathname: () => '/settings/members' }))
vi.mock('@/hooks/use-settings-nav', () => ({
  useSettingsNav: () => [
    {
      id: 'org',
      label: 'Organization',
      items: [
        {
          id: 'members',
          label: 'Members',
          title: 'Members',
          url: '/settings/members',
          icon: () => null,
          keywords: [],
          searchAnchors: [],
        },
      ],
    },
  ],
  settingsSections: (items: unknown[]) => [{ section: undefined, label: undefined, items }],
}))
vi.mock('../sidebar-nav-view', () => ({
  SidebarViewSwitch: ({ label, href }: { label: string; href: string }) => (
    <a href={href}>{label}</a>
  ),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { SidebarProvider, useSidebar } from '@/components/ui/sidebar'
import { TooltipProvider } from '@/components/ui/tooltip'
import { SettingsSidebarNav } from '../settings-sidebar-nav'

function Sheet() {
  const { openMobile } = useSidebar()
  return <span data-testid="sheet">{String(openMobile)}</span>
}

function view() {
  return render(
    <TooltipProvider>
      <SidebarProvider defaultOpen>
        <SettingsSidebarNav />
        <Sheet />
      </SidebarProvider>
    </TooltipProvider>
  )
}

describe('SettingsSidebarNav on a tablet (768-1023 px)', () => {
  it('shows a labelled button that opens the list instead of a rail of unnamed icons', async () => {
    tablet = true
    view()
    expect(screen.queryByText('Members')).toBeNull()
    await userEvent.click(screen.getByTestId('settings-sections-button'))
    expect(screen.getByTestId('sheet').textContent).toBe('true')
    expect(screen.getByTestId('settings-sections-button').textContent).toContain(
      'Settings sections'
    )
  })

  it('keeps the full list on a desktop sidebar', () => {
    tablet = false
    view()
    expect(screen.getByText('Members')).toBeTruthy()
    expect(screen.queryByTestId('settings-sections-button')).toBeNull()
  })
})

describe('the way back from the settings', () => {
  it.each([
    ['/findings?severity=high', '/findings?severity=high'],
    ['/..//other.example', '/'],
    ['//other.example', '/'],
  ])('a remembered page %j opens %j', async (kept, want) => {
    window.sessionStorage.setItem('openctem:settings-return-to', kept)
    view()
    expect(await screen.findByRole('link', { name: 'Back to app' })).toHaveAttribute('href', want)
    window.sessionStorage.clear()
  })
})
