import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { usePathname } from 'next/navigation'

const viewport = vi.hoisted(() => ({ mobile: false, tablet: false }))
vi.mock('@/hooks/use-mobile', async (orig) => ({
  ...(await orig<typeof import('@/hooks/use-mobile')>()),
  useIsMobile: () => viewport.mobile,
  useIsTablet: () => viewport.tablet,
}))

// The real menu, filtered as the hook filters it: by permission.
const access = vi.hoisted(() => ({ permissions: null as string[] | null }))
vi.mock('@/hooks/use-settings-nav', async () => {
  const { settingsNav } = await import('@/config/settings-nav')
  return {
    useSettingsNav: () =>
      settingsNav
        .map((g) => ({
          ...g,
          label: g.title,
          items: g.items
            .filter(
              (i) =>
                !i.permission ||
                !access.permissions ||
                [i.permission].flat().some((p) => access.permissions?.includes(p))
            )
            .map((i) => ({
              ...i,
              label: i.title,
              desc: i.description,
              groupLabel: g.title,
              groupTitle: g.title,
              searchAnchors: (i.anchors ?? []).map((a) => ({ ...a, label: a.title })),
            })),
        }))
        .filter((g) => g.items.length > 0),
    settingsSections: (items: { section?: string }[]) =>
      [...new Set(items.map((i) => i.section))].map((section) => ({
        section,
        label: section,
        items: items.filter((i) => i.section === section),
      })),
  }
})

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { SidebarProvider } from '@/components/ui/sidebar'
import { TooltipProvider } from '@/components/ui/tooltip'
import { settingsNav, settingsNavItems } from '@/config/settings-nav'
import { SettingsMenuButton } from '../settings-menu-button'
import { SettingsSidebarNav } from '../settings-sidebar-nav'

const at = (path: string) => vi.mocked(usePathname).mockReturnValue(path)
const tree = (open = true) => (
  <TooltipProvider>
    <SidebarProvider defaultOpen={open}>
      <SettingsSidebarNav />
    </SidebarProvider>
  </TooltipProvider>
)
const openGroups = () =>
  screen
    .queryAllByRole('button', { expanded: true })
    .map((b) => b.querySelector('span')?.textContent)
const group = (name: string) => screen.getByRole('button', { name: new RegExp(`^${name}`) })

beforeEach(() => {
  viewport.mobile = false
  viewport.tablet = false
  access.permissions = null
  at('/settings/general')
})

describe('the settings menu', () => {
  it('opens the group of the current page and names the groups, with no number beside them', () => {
    at('/settings/mcp')
    render(tree())
    expect(openGroups()).toEqual(['AI'])
    expect(screen.getByRole('link', { name: 'Outside AI apps (MCP)' })).toHaveAttribute(
      'aria-current',
      'page'
    )
    for (const g of settingsNav) expect(group(g.title).textContent).toBe(g.title)
  })

  it('opens one group at a time, and closes the open one when it is pressed', async () => {
    const user = userEvent.setup()
    render(tree())
    await user.click(group('Scanning'))
    expect(openGroups()).toEqual(['Scanning'])
    expect(screen.queryByRole('link', { name: 'General' })).toBeNull()
    await user.click(group('Scanning'))
    expect(openGroups()).toEqual([])
  })

  it('follows a move to a page of another group', async () => {
    const user = userEvent.setup()
    const { rerender } = render(tree())
    await user.click(group('Integrations'))
    at('/settings/members')
    rerender(tree())
    expect(openGroups()).toEqual(['People and access'])
  })

  it('works from the keyboard: Enter and Space open a group, its pages come next', async () => {
    const user = userEvent.setup()
    render(tree())
    group('Scanning').focus()
    await user.keyboard('{Enter}')
    expect(openGroups()).toEqual(['Scanning'])
    await user.tab()
    expect(screen.getByRole('link', { name: 'Scope policy' })).toHaveFocus()
    group('Integrations').focus()
    await user.keyboard(' ')
    expect(openGroups()).toEqual(['Integrations'])
  })

  // Every page of the menu, for each kind of person, is one press away at most.
  it.each([
    ['owner', null],
    ['no role', []],
    ['member', ['findings:read', 'scans:read', 'sla:read', 'members:read']],
    ['auditor', ['audit:read']],
  ])('%s reaches every page they may open', async (_who, permissions) => {
    access.permissions = permissions
    const user = userEvent.setup()
    render(tree())
    const mine = settingsNavItems.filter(
      (i) =>
        !i.permission ||
        !permissions ||
        [i.permission].flat().some((p) => (permissions as string[]).includes(p))
    )
    const reached = new Set<string>()
    const collect = () => {
      for (const a of screen.getAllByRole('link')) reached.add(a.getAttribute('href') ?? '')
    }
    collect()
    for (const b of screen.queryAllByRole('button', { expanded: false })) {
      await user.click(b)
      collect()
    }
    reached.delete('/')
    expect([...reached].sort()).toEqual(mine.map((i) => i.url).sort())
  })

  it('folds nothing for a person who sees only a few pages', () => {
    access.permissions = []
    at('/settings/me')
    render(tree())
    expect(screen.queryAllByRole('button', { expanded: false })).toEqual([])
    expect(screen.getByRole('link', { name: 'Membership' })).toBeVisible()
    expect(screen.getByText('You in this organization')).toBeVisible()
  })

  it('search finds a page in a closed group and says what it is for', async () => {
    const user = userEvent.setup()
    render(tree())
    await user.type(screen.getByRole('searchbox'), 'wordlist')
    const hit = screen.getByRole('link', { name: /^Wordlists/ })
    expect(hit).toHaveTextContent('Words subdomain discovery tries under your domains.')
    await user.clear(screen.getByRole('searchbox'))
    expect(openGroups()).toEqual(['Organization'])
  })

  it('keeps every icon on the desktop icon rail, where group names do not show', () => {
    render(tree(false))
    expect(screen.queryAllByRole('button', { expanded: false })).toEqual([])
    expect(screen.getAllByRole('link')).toHaveLength(settingsNavItems.length + 1)
  })
})

describe('the Settings menu button above a page', () => {
  const page = (open = true) =>
    render(
      <SidebarProvider defaultOpen={open}>
        <SettingsMenuButton />
      </SidebarProvider>
    )
  const button = () => screen.queryByRole('button', { name: 'Settings menu' })

  it('stands on a phone and beside the tablet rail, by name', () => {
    viewport.mobile = true
    const phone = page()
    expect(within(phone.container).getByText('Settings menu')).toBeVisible()
    phone.unmount()
    viewport.mobile = false
    viewport.tablet = true
    page(false)
    expect(button()).toBeInTheDocument()
  })

  it('is not on a desktop, nor on a sub-page', () => {
    const desktop = page()
    expect(button()).toBeNull()
    desktop.unmount()
    viewport.mobile = true
    at('/settings/scanning/profiles/abc')
    page()
    expect(button()).toBeNull()
  })
})
