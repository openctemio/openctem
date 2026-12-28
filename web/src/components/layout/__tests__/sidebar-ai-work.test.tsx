import { render, screen } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { describe, expect, it, vi } from 'vitest'

import { sidebarData } from '@/config/sidebar-data'
import { Permission } from '@/lib/permissions/constants'

const get = vi.fn(async () => ({ is_enabled: false, reason: 'not_enabled', data: [], total: 0 }))
vi.mock('@/lib/api/client', async (real) => ({
  ...(await real<typeof import('@/lib/api/client')>()),
  get: (...a: []) => get(...a),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({ useModuleEnabled: () => true }))
vi.mock('@/lib/permissions/use-filtered-sidebar', () => ({
  useFilteredSidebarData: (data: unknown) => ({ data, isModulesLoading: false }),
}))
vi.mock('@/context/layout-provider', () => ({ useLayout: () => ({}) }))
vi.mock('@/components/ui/sidebar', () => {
  const Box = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>
  return { Sidebar: Box, SidebarContent: Box, SidebarHeader: Box, SidebarRail: () => null }
})
vi.mock('../nav-group', () => ({
  NAV_COLUMN_CLASS: '',
  NavClusterDivider: () => null,
  NavClusterLabel: () => null,
  NavGroup: ({ items }: { items: { title: string }[] }) => (
    <ul>
      {items.map((i) => (
        <li key={i.title}>{i.title}</li>
      ))}
    </ul>
  ),
}))
vi.mock('../team-switcher', () => ({ TeamSwitcher: () => null }))
vi.mock('../sidebar-brand', () => ({ SidebarBrand: () => null }))
vi.mock('../settings-sidebar-nav', () => ({
  SettingsSidebarNav: () => null,
  useRememberAppPath: () => {},
}))
vi.mock('../sidebar-footer-links', () => ({ SidebarFooterLinks: () => null }))
vi.mock('../nav-pinned', () => ({ NavPinned: () => null }))
vi.mock('../sidebar-nav-view', () => ({
  SidebarNavViewProvider: ({ children }: { children: React.ReactNode }) => children,
  SidebarNavViews: ({ views }: { views: { app: React.ReactNode } }) => views.app,
}))

const { AppSidebar } = await import('../app-sidebar')

describe('the menu row "AI work"', () => {
  it('goes by the permission and the module only', () => {
    const row = sidebarData.navGroups
      .flatMap((g) => g.items)
      .find((i) => 'url' in i && i.url === '/ai-work')
    expect(row).toMatchObject({
      permission: [Permission.AITriageRead, Permission.AITriageTrigger],
      module: 'ai_triage',
    })
  })

  it('asks nothing: the menu is on every page', async () => {
    render(
      <SWRConfig value={{ provider: () => new Map() }}>
        <AppSidebar />
      </SWRConfig>
    )
    expect(screen.getByText('AI work')).toBeInTheDocument()
    await new Promise((done) => setTimeout(done, 50))
    expect(get).not.toHaveBeenCalled()
    expect(screen.getByText('AI work')).toBeInTheDocument()
  })
})
