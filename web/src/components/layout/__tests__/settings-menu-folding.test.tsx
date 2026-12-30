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
const access = vi.hoisted(() => ({
  permissions: null as string[] | null,
  without: [] as string[],
}))
vi.mock('@/hooks/use-settings-nav', async () => {
  const { settingsNav } = await import('@/config/settings-nav')
  return {
    useSettingsNav: () =>
      settingsNav
        .filter((g) => !access.without.includes(g.id))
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
              menuLabel: i.menuTitle ?? i.title,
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
import { GroupedNav } from '../grouped-nav'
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
  access.without = []
  at('/settings/general')
})

describe('the settings menu', () => {
  it('opens the group of the current page and names the groups, with no number beside them', () => {
    at('/settings/mcp')
    render(tree())
    expect(openGroups()).toEqual(['AI'])
    expect(screen.getByRole('link', { name: 'Outside apps (MCP)' })).toHaveAttribute(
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
    expect(openGroups()).toEqual(['People'])
  })

  it('works from the keyboard: Enter and Space open a group, its pages come next', async () => {
    const user = userEvent.setup()
    render(tree())
    group('Scanning').focus()
    await user.keyboard('{Enter}')
    expect(openGroups()).toEqual(['Scanning'])
    await user.tab()
    expect(screen.getByRole('link', { name: 'Scope' })).toHaveFocus()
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
    expect(screen.getByText('You')).toBeVisible()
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

// What a person sees of the menu from top to bottom: the group names, and a
// line where one cluster ends and the next begins.
const rows = (container: HTMLElement) =>
  [...container.querySelectorAll('button[aria-expanded], [data-slot="sidebar-separator"]')].map(
    (el) => (el.matches('button') ? el.querySelector('span')?.textContent : '-')
  )

describe('the look of the folding menu', () => {
  it('puts one hidden icon before every group name', () => {
    render(tree())
    for (const g of settingsNav) {
      const icons = group(g.title).querySelectorAll(':scope > svg')
      // The group's own icon, then the chevron.
      expect(icons, g.id).toHaveLength(2)
      expect(group(g.title).firstElementChild, g.id).toBe(icons[0])
      expect(icons[0]).toHaveAttribute('aria-hidden', 'true')
    }
  })

  it('indents the pages of the open group under a guide line, without icons', () => {
    at('/settings/mcp')
    render(tree())
    const link = screen.getByRole('link', { name: 'Outside apps (MCP)' })
    expect(link).toHaveAttribute('data-slot', 'sidebar-menu-sub-button')
    expect(link.closest('[data-slot="sidebar-menu-sub"]')).not.toBeNull()
    expect(link.querySelector('svg')).toBeNull()
    const list = document.getElementById(group('AI').getAttribute('aria-controls')!)
    expect(list).toContainElement(link)
  })

  it('keeps the sub-headings of a long group inside the list the group opens', () => {
    at('/settings/scanning/tools')
    render(tree())
    const list = document.getElementById(group('Tools and sensors').getAttribute('aria-controls')!)!
    const tools = settingsNav.find((g) => g.id === 'tools')!
    expect(within(list).getAllByRole('link')).toHaveLength(tools.items.length)
    for (const section of new Set(tools.items.map((i) => i.section).filter(Boolean)))
      expect(within(list).getByText(section!)).toBeVisible()
  })

  it('draws a line between the clusters, none at the top or bottom', () => {
    const { container } = render(tree())
    const [you, org, ai, access_, oversight, findings, scanning, tools, integrations] =
      settingsNav.map((g) => g.title)
    expect(rows(container)).toEqual([
      you,
      '-',
      org,
      ai,
      access_,
      oversight,
      '-',
      findings,
      scanning,
      '-',
      tools,
      integrations,
    ])
  })

  it.each([
    ['the first', ['membership']],
    ['a middle', ['findings', 'scanning']],
    ['the last', ['tools', 'integrations']],
  ])('draws no line beside %s cluster a person does not have', (_which, without) => {
    access.without = without
    const { container } = render(tree())
    const seen = rows(container)
    expect(seen.filter((r) => r === '-')).toHaveLength(2)
    expect(seen[0]).not.toBe('-')
    expect(seen.at(-1)).not.toBe('-')
    expect(seen.join()).not.toContain('-,-')
  })

  it('keeps page icons, with no line or indent, in search and in a short menu', async () => {
    const user = userEvent.setup()
    const { container, unmount } = render(tree())
    const plain = (c: HTMLElement) => {
      expect(c.querySelector('[data-slot="sidebar-separator"]')).toBeNull()
      expect(c.querySelector('[data-slot="sidebar-menu-sub"]')).toBeNull()
    }
    await user.type(screen.getByRole('searchbox'), 'wordlist')
    expect(screen.getByRole('link', { name: /^Wordlists/ }).querySelector('svg')).not.toBeNull()
    plain(container)
    unmount()
    access.permissions = []
    at('/settings/me')
    const short = render(tree())
    expect(screen.getByRole('link', { name: 'Membership' }).querySelector('svg')).not.toBeNull()
    plain(short.container)
  })
})

describe('short names', () => {
  it('names a page without the noun its open group gives, in a list named by the group', () => {
    at('/settings/ai')
    render(tree())
    const list = screen.getByRole('list', { name: 'AI' })
    expect(within(list).getByRole('link', { name: 'General' })).toHaveAttribute(
      'aria-current',
      'page'
    )
    expect(within(list).getByRole('link', { name: 'Who can use' })).toBeVisible()
    expect(within(list).queryByRole('link', { name: 'Who can use AI' })).toBeNull()
  })

  it('keeps the full name in search, in a short menu and on the icon rail', async () => {
    const user = userEvent.setup()
    const { unmount } = render(tree())
    await user.type(screen.getByRole('searchbox'), 'who can use')
    expect(screen.getByRole('link', { name: /^Who can use AI/ })).toBeVisible()
    unmount()
    const rail = render(tree(false))
    expect(screen.getByRole('link', { name: 'Who can use AI' })).toBeInTheDocument()
    rail.unmount()
    access.permissions = []
    at('/settings/me')
    render(tree())
    expect(screen.getByRole('link', { name: 'My connected AI apps' })).toBeVisible()
  })
})

describe('GroupedNav', () => {
  const Icon = () => <svg data-testid="page-icon" />
  const items = [{ key: 'a', title: 'A', url: '/a', icon: Icon }]
  const show = (sections: Parameters<typeof GroupedNav>[0]['sections']) =>
    render(
      <SidebarProvider>
        <GroupedNav sections={sections} />
      </SidebarProvider>
    )

  // An extension's group may bring no icon: its name still starts where the others do.
  it('gives a folding group without an icon a stand-in', () => {
    show([{ key: 'x', label: 'Extra', fold: { open: false, onToggle: () => {} }, items }])
    expect(group('Extra').querySelectorAll(':scope > svg')).toHaveLength(2)
  })

  // The platform admin console uses sections without folding: unchanged.
  it('draws sections that do not fold as a flat list with page icons', () => {
    const { container } = show([
      { key: 'x', items },
      { key: 'y', label: 'Operate', items: [{ ...items[0], key: 'b', url: '/b' }] },
    ])
    expect(screen.getAllByTestId('page-icon')).toHaveLength(2)
    expect(screen.queryByRole('button')).toBeNull()
    expect(container.querySelector('[data-slot="sidebar-menu-sub"]')).toBeNull()
    expect(container.querySelector('[data-slot="sidebar-separator"]')).toBeNull()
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
