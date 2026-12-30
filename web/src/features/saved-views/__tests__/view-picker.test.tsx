/**
 * The view picker: a list's title is the button that changes its view. Every
 * row's own buttons can be reached and used with the keyboard, and closing
 * gives the focus back to the title.
 */
import axe from 'axe-core'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { SavedViewsMenu } from '../components/saved-views-menu'
import { deleteSavedView, duplicateSavedView, type SavedView } from '../api/use-saved-views'

const LONG = 'High findings on the payment gateways to handle before the quarterly review'
const own = { id: 'v1', name: 'Critical internet-facing', is_owner: true, group_name: '' }
const others = { id: 'v2', name: LONG, is_owner: false, group_name: '', shared_with_org: true }
let phone = false
const toggle = vi.fn()

vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => phone }))
vi.mock('../api/use-saved-views', async (orig) => ({
  ...(await orig<typeof import('../api/use-saved-views')>()),
  useSavedViews: () => ({ views: [own, others] as unknown as SavedView[], mutate: vi.fn() }),
  deleteSavedView: vi.fn(() => Promise.resolve()),
  duplicateSavedView: vi.fn(() => Promise.resolve({ id: 'v3', name: 'Copy' })),
}))
vi.mock('@/features/access-control/api/use-groups', () => ({
  useMyGroups: () => ({ groups: [] }),
}))
vi.mock('@/features/nav-pins/api/use-nav-pins', () => ({
  useNavPins: () => ({
    isPinned: (p: { ref: string }) => p.ref === 'closed',
    toggle,
  }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => false }),
}))

const views = [
  { key: 'active', label: 'Active', href: '/findings?state=open', count: 1234, current: true },
  {
    key: 'sla_breached',
    label: 'SLA breached',
    href: '/findings?state=open&sla_status=overdue,exceeded',
    count: 7,
    danger: true,
    current: false,
  },
  { key: 'closed', label: 'Closed', href: '/findings?state=closed', count: 0, current: false },
]

const onSelect = vi.fn()
const setup = (title = 'Active') =>
  render(
    <SavedViewsMenu
      page="findings"
      picker={{ title, label: 'Findings views', views }}
      onSelect={onSelect}
    />
  )
const trigger = () => screen.getByTestId('view-picker')
const open = async () => {
  await userEvent.click(trigger())
  return screen.findByRole('dialog', { name: 'Findings views' })
}

beforeEach(() => {
  phone = false
  toggle.mockClear()
  onSelect.mockClear()
  vi.mocked(deleteSavedView).mockClear()
  vi.mocked(duplicateSavedView).mockClear()
})

describe('the view picker', () => {
  it('is the title: it reads the view and opens the list of views', async () => {
    setup()
    expect(trigger()).toHaveAccessibleName('Active')
    expect(trigger()).toHaveAttribute('aria-expanded', 'false')
    const panel = await open()
    expect(within(panel).getByRole('link', { name: /^Active/ })).toHaveAttribute(
      'href',
      '/findings?state=open'
    )
    expect(within(panel).getByRole('link', { name: /^Active/ })).toHaveAttribute('aria-current')
    expect(within(panel).getByRole('list', { name: 'My views' })).toHaveTextContent(own.name)
    expect(within(panel).getByRole('list', { name: 'Shared with my groups' })).toHaveTextContent(
      LONG
    )
  })

  it('says Loading while the name is not known, and stays the same button', () => {
    const { rerender } = setup('')
    const before = trigger()
    expect(before).toHaveTextContent('Loading…')
    rerender(
      <SavedViewsMenu
        page="findings"
        picker={{ title: 'Closed', label: 'Findings views', views }}
        onSelect={onSelect}
      />
    )
    expect(trigger()).toBe(before)
    expect(before).toHaveTextContent('Closed')
  })

  it('shows counts, nothing for a zero, and only the SLA one in the error colour', async () => {
    setup()
    const panel = await open()
    const count = (name: RegExp) =>
      within(panel).getByRole('link', { name }).querySelector('[data-slot="view-count"]')
    expect(count(/^Active/)).toHaveTextContent('1,234')
    expect(count(/^Active/)).not.toHaveClass('text-destructive')
    expect(count(/^SLA breached/)).toHaveClass('text-destructive')
    expect(count(/^Closed/)).toBeNull()
  })

  it('wraps a long name instead of cutting it', async () => {
    setup()
    const name = within(await open()).getByText(LONG)
    expect(name).not.toHaveClass('truncate')
    expect(name).toHaveClass('break-words')
  })

  it('moves by arrow keys between views and along the buttons of one', async () => {
    const user = userEvent.setup()
    setup()
    trigger().focus()
    await user.keyboard('{Enter}')
    const panel = await screen.findByRole('dialog', { name: 'Findings views' })
    await waitFor(() => expect(within(panel).getByRole('link', { name: /^Active/ })).toHaveFocus())
    await user.keyboard('{ArrowDown}')
    expect(within(panel).getByRole('link', { name: /^SLA breached/ })).toHaveFocus()
    await user.keyboard('{ArrowRight}')
    expect(within(panel).getByRole('button', { name: 'Pin SLA breached to the top' })).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(toggle).toHaveBeenCalledWith({ kind: 'quick_view', ref: 'sla_breached' })
    // Pinning keeps the picker open and the focus where it is.
    expect(panel).toBeInTheDocument()
    await user.keyboard('{ArrowDown}{ArrowDown}{ArrowRight}')
    expect(within(panel).getByRole('button', { name: `Delete view ${own.name}` })).toHaveFocus()
    await user.tab()
    expect(within(panel).getByRole('button', { name: `Pin ${own.name} to the top` })).toHaveFocus()
    await user.keyboard('{End}')
    expect(
      within(panel).getByRole('button', { name: 'Save current filters as a view' })
    ).toHaveFocus()
    await user.keyboard('{Home}{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(trigger()).toHaveFocus()
  })

  it('says Unpin on a pinned view', async () => {
    setup()
    expect(within(await open()).getByRole('button', { name: 'Unpin Closed' })).toBeInTheDocument()
  })

  it('choosing a view of your own opens it and gives the focus back to the title', async () => {
    setup()
    await userEvent.click(within(await open()).getByRole('button', { name: own.name }))
    expect(onSelect).toHaveBeenCalledWith(own)
    await waitFor(() => expect(trigger()).toHaveFocus())
  })

  it('asks before deleting, and Cancel gives the focus back to the title', async () => {
    const user = userEvent.setup()
    setup()
    await user.click(within(await open()).getByRole('button', { name: `Delete view ${own.name}` }))
    const ask = await screen.findByRole('alertdialog')
    expect(ask).toHaveTextContent(`Delete view "${own.name}"?`)
    expect(deleteSavedView).not.toHaveBeenCalled()
    await user.click(within(ask).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(trigger()).toHaveFocus())
    expect(deleteSavedView).not.toHaveBeenCalled()

    await user.click(within(await open()).getByRole('button', { name: `Delete view ${own.name}` }))
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(deleteSavedView).toHaveBeenCalledWith('v1'))
  })

  it("offers Delete only to a view's owner, Duplicate to everyone else", async () => {
    setup()
    const panel = await open()
    expect(within(panel).queryByRole('button', { name: `Delete view ${LONG}` })).toBeNull()
    expect(within(panel).queryByRole('button', { name: `Duplicate view ${own.name}` })).toBeNull()
    await userEvent.click(within(panel).getByRole('button', { name: `Duplicate view ${LONG}` }))
    await waitFor(() => expect(duplicateSavedView).toHaveBeenCalled())
  })

  it('opens the save dialog from its last row', async () => {
    setup()
    await userEvent.click(
      within(await open()).getByRole('button', { name: 'Save current filters as a view' })
    )
    expect(await screen.findByRole('dialog', { name: 'Save view' })).toBeInTheDocument()
  })

  it('is a sheet on a phone, with 48 px rows and 44 px buttons that always show', async () => {
    phone = true
    setup()
    expect(trigger()).toHaveAttribute('aria-haspopup', 'dialog')
    const panel = await open()
    expect(within(panel).getByRole('link', { name: /^Active/ })).toHaveClass('min-h-12')
    const pin = within(panel).getByRole('button', { name: 'Pin Active to the top' })
    expect(pin).toHaveClass('size-11')
    expect(pin).not.toHaveClass('opacity-0')
  })

  it('has no accessibility violations', async () => {
    setup()
    const res = await axe.run(await open(), {
      rules: { 'color-contrast': { enabled: false }, region: { enabled: false } },
    })
    expect(res.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(' ')}`)).toEqual(
      []
    )
  })
})
