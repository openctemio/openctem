/**
 * ActionMenu: one item model, an anchored menu from 768 px up and a bottom
 * sheet below (web/docs/ui-style-contract.md, "Floating surfaces"). The
 * content rules are enforced by normalizeActionItems, not by review.
 */
import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ClipboardList, FileUp, Trash2 } from 'lucide-react'
import * as React from 'react'
import { renderToString } from 'react-dom/server'

import { Link2 } from 'lucide-react'
import { ActionMenu, soleAction, type ActionMenuEntry } from '../action-menu'
import { normalizeActionItems } from '../action-menu-model'

describe('normalizeActionItems', () => {
  it('keeps groups in first-seen order and moves destructive items last, on their own', () => {
    const menu = normalizeActionItems([
      { id: 'delete', label: 'Delete', destructive: true },
      { id: 'edit', label: 'Edit', group: 'Change' },
      { id: 'copy', label: 'Copy ID' },
      { id: 'rename', label: 'Rename', group: 'Change' },
    ])
    expect(menu.groups.map((g) => g.items.map((i) => i.id))).toEqual([
      ['edit', 'rename'],
      ['copy'],
      ['delete'],
    ])
  })

  it('shows a group heading only for two items or more in a menu of two groups or more', () => {
    const one = normalizeActionItems([
      { id: 'import', label: 'Import results', group: 'Create' },
      { id: 'approvals', label: 'Approvals' },
    ])
    expect(one.groups.map((g) => g.label)).toEqual([undefined, undefined])

    const two = normalizeActionItems([
      { id: 'csv', label: 'CSV', group: 'Export' },
      { id: 'json', label: 'JSON', group: 'Export' },
      { id: 'approvals', label: 'Approvals' },
    ])
    expect(two.groups.map((g) => g.label)).toEqual(['Export', undefined])

    const alone = normalizeActionItems([
      { id: 'csv', label: 'CSV', group: 'Export' },
      { id: 'json', label: 'JSON', group: 'Export' },
    ])
    expect(alone.groups[0].label).toBeUndefined()
  })

  it('shows icons for every item or for none', () => {
    expect(
      normalizeActionItems([
        { id: 'a', label: 'A', icon: FileUp },
        { id: 'b', label: 'B', icon: ClipboardList },
      ]).icons
    ).toBe(true)
    expect(
      normalizeActionItems([
        { id: 'a', label: 'A', icon: FileUp },
        { id: 'b', label: 'B' },
      ]).icons
    ).toBe(false)
  })

  it('splits a section off with a divider and never heads it', () => {
    const menu = normalizeActionItems([
      { id: 'view', label: 'View' },
      { id: 'copy', label: 'Copy ID', section: 'copy' },
      { id: 'link', label: 'Copy link', section: 'copy' },
      { id: 'csv', label: 'CSV', group: 'Export' },
      { id: 'json', label: 'JSON', group: 'Export' },
    ])
    expect(menu.groups.map((g) => g.items.map((i) => i.id))).toEqual([
      ['view'],
      ['copy', 'link'],
      ['csv', 'json'],
    ])
    expect(menu.groups.map((g) => g.label)).toEqual([undefined, undefined, 'Export'])
  })

  it('drops an empty submenu and has no groups for no items', () => {
    expect(
      normalizeActionItems([{ id: 's', kind: 'sub', label: 'Move to', items: [] }]).groups
    ).toEqual([])
    expect(normalizeActionItems([]).groups).toEqual([])
  })
})

const desktopWidth = window.innerWidth

function setWidth(w: number) {
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: w })
}

/** The menu code loads lazily: wait until the trigger is the real one. */
async function menuReady() {
  await waitFor(() => expect(document.querySelector('[data-action-menu-pending]')).toBeNull())
}

function Harness({ items, onImport }: { items?: ActionMenuEntry[]; onImport?: () => void }) {
  return (
    <ActionMenu
      title="Findings"
      label="Actions for Findings"
      trigger={<button aria-label="More actions">More</button>}
      items={
        items ?? [
          {
            id: 'import',
            group: 'Create',
            label: 'Import results',
            icon: FileUp,
            onSelect: onImport,
          },
          { id: 'approvals', label: 'Approvals', icon: ClipboardList, href: '/findings/approvals' },
          {
            id: 'delete',
            label: 'Delete view',
            icon: Trash2,
            destructive: true,
            disabledReason: 'Built-in views cannot be deleted',
          },
          {
            id: 'move',
            kind: 'sub',
            label: 'Move to',
            items: [
              { id: 'p1', label: 'Project one' },
              { id: 'p2', label: 'Project two' },
            ],
          },
        ]
      }
    />
  )
}

describe('ActionMenu from 768 px up', () => {
  beforeEach(() => setWidth(1024))
  afterEach(() => setWidth(desktopWidth))

  it('is an anchored menu (APG menu button) with no heading over a single item', async () => {
    render(<Harness />)
    await menuReady()
    const trigger = screen.getByRole('button', { name: 'More actions' })
    expect(trigger).toHaveAttribute('aria-haspopup', 'menu')
    await userEvent.click(trigger)
    const menu = await screen.findByRole('menu', { name: 'More actions' })
    expect(within(menu).getByRole('menuitem', { name: 'Import results' })).toBeVisible()
    expect(within(menu).queryByText('Create')).toBeNull()
    // Destructive last: after every other item.
    const items = within(menu).getAllByRole('menuitem')
    expect(items.at(-1)).toHaveTextContent('Delete view')
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull())
    expect(trigger).toHaveFocus()
  })

  it('renders the real trigger at once when its code is already in', async () => {
    // A fresh module whose code was loaded before the first render: as a second
    // menu on a page finds it. A first pass that suspends would show the busy
    // placeholder, which the real button then replaces under a press in flight.
    vi.resetModules()
    const fresh = await import('../action-menu')
    await fresh.preloadActionMenu()
    const html = renderToString(
      <fresh.ActionMenu
        title="Findings"
        label="Actions for Findings"
        trigger={<button aria-label="More actions">More</button>}
        items={[
          { id: 'import', label: 'Import results' },
          { id: 'export', label: 'Export results' },
        ]}
      />
    )
    expect(html).toContain('aria-label="More actions"')
    expect(html).not.toContain('data-action-menu-pending')
  })

  it('opens for a press made while its code was still loading', async () => {
    // A fresh module: React.lazy keeps what it loaded once, per module instance.
    vi.resetModules()
    const { ActionMenu: FreshMenu } = await import('../action-menu')
    const onRow = vi.fn()
    render(
      <div onClick={onRow}>
        <FreshMenu
          title="Findings"
          label="Actions for Findings"
          trigger={<button aria-label="More actions">More</button>}
          items={[
            { id: 'import', label: 'Import results' },
            { id: 'approvals', label: 'Approvals' },
          ]}
        />
      </div>
    )
    const pending = screen.getByRole('button', { name: 'More actions' })
    expect(pending).toHaveAttribute('data-action-menu-pending')
    expect(pending).toHaveAttribute('aria-busy', 'true')
    await userEvent.click(pending)
    const menu = await screen.findByRole('menu', { name: 'More actions' })
    expect(within(menu).getByRole('menuitem', { name: 'Import results' })).toBeVisible()
    expect(onRow).not.toHaveBeenCalled()
  })

  it('is never a menu of one item: the trigger becomes that action, in its place', async () => {
    const onSelect = vi.fn()
    const onRow = vi.fn()
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(
      <div onClick={onRow}>
        <ActionMenu
          title="Findings"
          label="Actions for Findings"
          trigger={
            <button aria-label="More actions" className="size-control">
              More
            </button>
          }
          items={[{ id: 'link', label: 'Copy link', icon: Link2, onSelect }]}
        />
      </div>
    )
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
    const action = screen.getByRole('button', { name: 'Copy link' })
    expect(action).not.toHaveAttribute('aria-haspopup')
    expect(action).toHaveClass('size-control')
    await userEvent.click(action)
    expect(onSelect).toHaveBeenCalledOnce()
    expect(onRow).not.toHaveBeenCalled()
    expect(screen.queryByRole('menu')).toBeNull()
    // Handled here, so the page gets no dev warning for it.
    expect(error).not.toHaveBeenCalled()
    error.mockRestore()
  })

  it('draws a lone item without an icon as a labelled button, never a menu', async () => {
    const onSelect = vi.fn()
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(
      <ActionMenu
        title="Campaign"
        label="Actions for Campaign"
        trigger={<button aria-label="More actions">More</button>}
        items={[{ id: 'export', label: 'Export findings (CSV)', onSelect }]}
      />
    )
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
    const action = screen.getByRole('button', { name: 'Export findings (CSV)' })
    expect(action).toHaveAttribute('data-sole-action')
    expect(action).not.toHaveAttribute('aria-haspopup')
    await userEvent.click(action)
    expect(onSelect).toHaveBeenCalledOnce()
    expect(screen.queryByRole('menu')).toBeNull()
    expect(error).not.toHaveBeenCalled()
    error.mockRestore()
  })

  it('keeps the trigger and menu for a lone item when the page asks (keepMenu)', async () => {
    render(
      <ActionMenu
        keepMenu
        title="Findings"
        label="Actions for Findings"
        trigger={<button aria-label="More actions">More</button>}
        items={[{ id: 'export', label: 'Export CSV', onSelect: vi.fn() }]}
      />
    )
    expect(await screen.findByRole('button', { name: 'More actions' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Export CSV' })).toBeNull()
  })

  it('keeps a lone destructive item behind the trigger, without the one-item error', async () => {
    const onSelect = vi.fn()
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(
      <ActionMenu
        title="WAF"
        label="Actions for WAF"
        trigger={<button aria-label="Actions for WAF">More</button>}
        items={[{ id: 'delete', label: 'Delete WAF', icon: Trash2, destructive: true, onSelect }]}
      />
    )
    expect(screen.queryByRole('button', { name: 'Delete WAF' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Actions for WAF' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Delete WAF' }))
    expect(onSelect).toHaveBeenCalledOnce()
    expect(error).not.toHaveBeenCalled()
    error.mockRestore()
    expect(soleAction([{ id: 'd', label: 'Delete', destructive: true, icon: Trash2 }])).toBeNull()
  })

  it('counts a submenu by its items: one item in one submenu is still one item', () => {
    expect(
      soleAction([{ id: 'x', kind: 'sub', label: 'Export', items: [{ id: 'csv', label: 'CSV' }] }])
        ?.id
    ).toBe('csv')
    expect(
      soleAction([
        { id: 'a', label: 'A' },
        { id: 'b', label: 'B' },
      ])
    ).toBeNull()
  })

  it('keeps clicks on the trigger and in the menu from reaching a clickable row', async () => {
    const onRow = vi.fn()
    const onImport = vi.fn()
    render(
      <div onClick={onRow}>
        <Harness onImport={onImport} />
      </div>
    )
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    const menu = await screen.findByRole('menu')
    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Import results' }))
    expect(onImport).toHaveBeenCalledOnce()
    expect(onRow).not.toHaveBeenCalled()
  })

  it('renders nothing when no item is left', () => {
    const { container } = render(<Harness items={[]} />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('ActionMenu below 768 px', () => {
  beforeEach(() => setWidth(390))
  afterEach(() => setWidth(desktopWidth))

  async function openSheet(onImport?: () => void) {
    render(<Harness onImport={onImport} />)
    await menuReady()
    const trigger = screen.getByRole('button', { name: 'More actions' })
    expect(trigger).toHaveAttribute('aria-haspopup', 'dialog')
    await userEvent.click(trigger)
    const sheet = await screen.findByRole('dialog', { name: 'Findings' })
    return { trigger, sheet }
  }

  it('is a bottom sheet titled with the object, a close button and no icons', async () => {
    const { sheet, trigger } = await openSheet()
    expect(trigger).toHaveAttribute('aria-expanded', 'true')
    expect(sheet).toHaveAttribute('data-vaul-drawer-direction', 'bottom')
    expect(within(sheet).getByRole('button', { name: 'Close' })).toBeVisible()
    expect(
      sheet.querySelectorAll('[data-slot="action-sheet-row"] svg.lucide-file-up')
    ).toHaveLength(0)
    const rows = [...sheet.querySelectorAll('[data-slot="action-sheet-row"]')].map(
      (r) => r.textContent
    )
    // Destructive group last.
    expect(rows.at(-1)).toContain('Delete view')
  })

  it('opens the sheet for a press made while its code was still loading', async () => {
    // A fresh module: React.lazy keeps what it loaded once, per module instance.
    vi.resetModules()
    const { ActionMenu: FreshMenu } = await import('../action-menu')
    render(
      <FreshMenu
        title="Findings"
        label="Actions for Findings"
        trigger={<button aria-label="More actions">More</button>}
        items={Array.from({ length: 7 }, (_, i) => ({ id: `a${i}`, label: `Action ${i + 1}` }))}
      />
    )
    const pending = screen.getByRole('button', { name: 'More actions' })
    expect(pending).toHaveAttribute('data-action-menu-pending')
    await userEvent.click(pending)
    const sheet = await screen.findByRole('dialog', { name: 'Findings' })
    expect(within(sheet).getByRole('button', { name: 'Action 7' })).toBeVisible()
  })

  it('shows the reason of an unavailable item as text and does not act on it', async () => {
    const { sheet } = await openSheet()
    const row = within(sheet).getByRole('button', { name: /Delete view/ })
    expect(row).toHaveAttribute('aria-disabled', 'true')
    expect(within(sheet).getByText('Built-in views cannot be deleted')).toBeVisible()
    expect(row).toHaveAccessibleDescription('Built-in views cannot be deleted')
    await userEvent.click(row)
    expect(screen.getByRole('dialog', { name: 'Findings' })).toBeInTheDocument()
  })

  it('runs an action and closes, returning focus to the trigger', async () => {
    const onImport = vi.fn()
    const { sheet, trigger } = await openSheet(onImport)
    await userEvent.click(within(sheet).getByRole('button', { name: 'Import results' }))
    expect(onImport).toHaveBeenCalledOnce()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(trigger).toHaveFocus())
  })

  it('keeps clicks on the trigger and in the sheet from reaching a clickable card', async () => {
    const onCard = vi.fn()
    const onImport = vi.fn()
    render(
      <div onClick={onCard}>
        <Harness onImport={onImport} />
      </div>
    )
    await menuReady()
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    const sheet = await screen.findByRole('dialog', { name: 'Findings' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Import results' }))
    expect(onImport).toHaveBeenCalledOnce()
    expect(onCard).not.toHaveBeenCalled()
  })

  it('drills into a submenu with a Back row; Escape goes back one level, then closes', async () => {
    const { sheet } = await openSheet()
    await userEvent.click(within(sheet).getByRole('button', { name: 'Move to' }))
    expect(await screen.findByRole('dialog', { name: 'Move to' })).toBeInTheDocument()
    expect(within(sheet).getByRole('button', { name: 'Back' })).toBeVisible()
    expect(within(sheet).getByRole('button', { name: 'Project one' })).toBeVisible()
    await userEvent.keyboard('{Escape}')
    expect(await screen.findByRole('dialog', { name: 'Findings' })).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('marks the current choice of a set inside a step', async () => {
    render(
      <ActionMenu
        title="Account"
        label="Account menu"
        trigger={<button aria-label="Account">A</button>}
        items={[
          { id: 'settings', label: 'All settings', href: '/settings' },
          {
            kind: 'sub',
            id: 'language',
            label: 'Language',
            items: [
              { id: 'en', label: 'English', checked: true, onSelect: () => {} },
              { id: 'vi', label: 'Tiếng Việt', checked: false, onSelect: () => {} },
            ],
          },
        ]}
      />
    )
    await menuReady()
    await userEvent.click(screen.getByRole('button', { name: 'Account' }))
    const sheet = await screen.findByRole('dialog', { name: 'Account' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Language' }))
    expect(within(sheet).getByRole('button', { name: 'English' })).toHaveAttribute(
      'aria-current',
      'true'
    )
    expect(within(sheet).getByRole('button', { name: 'Tiếng Việt' })).not.toHaveAttribute(
      'aria-current'
    )
  })

  it('focuses the first row only when opened from the keyboard', async () => {
    render(<Harness />)
    await menuReady()
    const trigger = screen.getByRole('button', { name: 'More actions' })
    trigger.focus()
    await userEvent.keyboard('{Enter}')
    const sheet = await screen.findByRole('dialog', { name: 'Findings' })
    await waitFor(() =>
      expect(within(sheet).getByRole('button', { name: 'Import results' })).toHaveFocus()
    )
  })
})

describe('ActionMenu below 768 px, by fit', () => {
  const desktopHeight = window.innerHeight
  beforeEach(() => setWidth(390))
  afterEach(() => {
    setWidth(desktopWidth)
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: desktopHeight })
  })

  const short: ActionMenuEntry[] = [
    { id: 'import', label: 'Import results', icon: FileUp },
    {
      id: 'approvals',
      label: 'Approvals',
      icon: ClipboardList,
      disabledReason: 'Needs the approver role',
    },
  ]

  it('a short menu that fits is an anchored menu with visible reasons', async () => {
    render(<Harness items={short} />)
    await menuReady()
    const trigger = screen.getByRole('button', { name: 'More actions' })
    expect(trigger).toHaveAttribute('aria-haspopup', 'menu')
    await userEvent.click(trigger)
    const menu = await screen.findByRole('menu', { name: 'More actions' })
    expect(within(menu).getByRole('menuitem', { name: 'Import results' })).toBeVisible()
    expect(within(menu).getByText('Needs the approver role')).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).toBeNull()
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull())
    expect(trigger).toHaveFocus()
  })

  it('seven items open the sheet', async () => {
    const many: ActionMenuEntry[] = Array.from({ length: 7 }, (_, i) => ({
      id: `a${i}`,
      label: `Action ${i}`,
    }))
    render(<Harness items={many} />)
    await menuReady()
    const trigger = screen.getByRole('button', { name: 'More actions' })
    expect(trigger).toHaveAttribute('aria-haspopup', 'dialog')
    await userEvent.click(trigger)
    expect(await screen.findByRole('dialog', { name: 'Findings' })).toBeInTheDocument()
    expect(screen.queryByRole('menu')).toBeNull()
  })

  it('a short menu without room beside its trigger opens the sheet', async () => {
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 90 })
    render(<Harness items={short} />)
    await menuReady()
    const trigger = screen.getByRole('button', { name: 'More actions' })
    await userEvent.click(trigger)
    expect(await screen.findByRole('dialog', { name: 'Findings' })).toBeInTheDocument()
    expect(screen.queryByRole('menu')).toBeNull()
  })

  it('from the keyboard, a menu without room opens the sheet on its first row', async () => {
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 90 })
    render(<Harness items={short} />)
    await menuReady()
    screen.getByRole('button', { name: 'More actions' }).focus()
    await userEvent.keyboard('{Enter}')
    const sheet = await screen.findByRole('dialog', { name: 'Findings' })
    await waitFor(() =>
      expect(within(sheet).getByRole('button', { name: 'Import results' })).toHaveFocus()
    )
  })
})

describe('ActionMenu opened by the page (controlled)', () => {
  const many: ActionMenuEntry[] = Array.from({ length: 9 }, (_, i) => ({
    id: `a${i}`,
    label: `Action ${i}`,
    group: i < 5 ? 'First' : 'Second',
  }))

  function Controlled({ onOpenChange }: { onOpenChange?: (o: boolean) => void }) {
    const [open, setOpen] = React.useState(false)
    return (
      <>
        <button onClick={() => setOpen(true)}>ask</button>
        <ActionMenu
          title="Add asset"
          label="Add asset"
          items={many}
          open={open}
          onOpenChange={(o) => {
            setOpen(o)
            onOpenChange?.(o)
          }}
          trigger={<button aria-label="Add asset trigger">Add</button>}
        />
      </>
    )
  }

  afterEach(() => setWidth(desktopWidth))

  it('opens the anchored menu on a wide screen and reports closing', async () => {
    setWidth(1024)
    const seen = vi.fn()
    render(<Controlled onOpenChange={seen} />)
    await menuReady()
    await userEvent.click(screen.getByRole('button', { name: 'ask' }))
    expect(await screen.findByRole('menu')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(seen).toHaveBeenCalledWith(false))
  })

  it('opens the bottom sheet on a phone, and reports closing', async () => {
    setWidth(390)
    const seen = vi.fn()
    render(<Controlled onOpenChange={seen} />)
    await menuReady()
    await userEvent.click(screen.getByRole('button', { name: 'ask' }))
    const sheet = await screen.findByRole('dialog', { name: 'Add asset' })
    expect(screen.queryByRole('menu')).toBeNull()
    await userEvent.click(within(sheet).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(seen).toHaveBeenCalledWith(false))
  })

  it('does not reopen when the user closes it, the items change and the page still says open', async () => {
    setWidth(390)
    function Stuck() {
      const [n, setN] = React.useState(0)
      // The page never lowers `open` and hands over a new items array each render.
      const items = many.map((m) => ({ ...m }))
      return (
        <>
          <button onClick={() => setN(n + 1)}>rerender</button>
          <ActionMenu
            title="Add asset"
            label="Add asset"
            items={items}
            open
            trigger={<button aria-label="Add asset trigger">Add</button>}
          />
        </>
      )
    }
    render(<Stuck />)
    await menuReady()
    const sheet = await screen.findByRole('dialog', { name: 'Add asset' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'rerender' }))
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('opens again for a second request after the page lowered the first', async () => {
    setWidth(390)
    render(<Controlled />)
    await menuReady()
    await userEvent.click(screen.getByRole('button', { name: 'ask' }))
    const sheet = await screen.findByRole('dialog', { name: 'Add asset' })
    await userEvent.click(within(sheet).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'ask' }))
    expect(await screen.findByRole('dialog', { name: 'Add asset' })).toBeInTheDocument()
  })
})
