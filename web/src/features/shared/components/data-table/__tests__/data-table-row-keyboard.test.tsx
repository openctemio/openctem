/**
 * A row (or phone card) that opens a detail on click opens from the keyboard
 * too: it is a tab stop, Enter and Space on it open it, keys on a control
 * inside it stay with that control, and it is described as "Press Enter to
 * open". A row whose name is a RowNameLink is no tab stop of its own: the
 * link is its keyboard way to the same detail.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable } from '../data-table'
import { RowNameLink } from '../../row-name-link'
import { PersonPhoneCard } from '@/features/organization/components/person-phone-card'

type Row = { id: string; name: string; count: number }
const rows: Row[] = [
  { id: '1', name: 'alpha', count: 1 },
  { id: '2', name: 'beta', count: 2 },
]

const columns = (menu = true): ColumnDef<Row>[] => [
  { accessorKey: 'name', header: 'Name', meta: { kind: 'name', label: 'Name' } },
  { accessorKey: 'count', header: 'Count', meta: { kind: 'number', label: 'Count' } },
  ...(menu
    ? [
        {
          id: 'actions',
          meta: { kind: 'actions' },
          cell: ({ row }) => (
            <button type="button" aria-label={`Actions for ${row.original.name}`} />
          ),
        } satisfies ColumnDef<Row>,
      ]
    : []),
]

const linkColumns = (onOpen: (r: Row) => void): ColumnDef<Row>[] => [
  {
    accessorKey: 'name',
    header: 'Name',
    meta: { kind: 'name', label: 'Name' },
    cell: ({ row }) => (
      <RowNameLink href={`/x/${row.original.id}`} onOpen={() => onOpen(row.original)}>
        {row.original.name}
      </RowNameLink>
    ),
  },
  { accessorKey: 'count', header: 'Count', meta: { kind: 'number', label: 'Count' } },
]

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

beforeEach(() => setWidth(1440))
afterEach(() => {
  setWidth(1440)
  vi.restoreAllMocks()
})

const bodyRows = () =>
  screen.getAllByRole('row').filter((r) => r.hasAttribute('data-row-id')) as HTMLElement[]

describe('DataTable rows that open on click', () => {
  it('are tab stops, and Enter or Space opens the focused row', async () => {
    const user = userEvent.setup()
    const open = vi.fn()
    render(<DataTable columns={columns(false)} data={rows} onRowClick={open} />)
    const [first, second] = bodyRows()
    expect(first.tabIndex).toBe(0)
    expect(second.tabIndex).toBe(0)

    first.focus()
    await user.keyboard('{Enter}')
    expect(open).toHaveBeenLastCalledWith(rows[0])

    await user.tab()
    expect(document.activeElement).toBe(second)
    await user.keyboard(' ')
    expect(open).toHaveBeenLastCalledWith(rows[1])
    expect(open).toHaveBeenCalledTimes(2)
  })

  it('leave keys on a control inside the row to that control', async () => {
    const user = userEvent.setup()
    const open = vi.fn()
    render(<DataTable columns={columns()} data={rows} onRowClick={open} />)
    const menu = within(bodyRows()[0]).getByRole('button', { name: 'Actions for alpha' })
    menu.focus()
    await user.keyboard('{Enter}')
    await user.keyboard(' ')
    expect(open).not.toHaveBeenCalled()
  })

  it('ignore Enter with a modifier key', async () => {
    const user = userEvent.setup()
    const open = vi.fn()
    render(<DataTable columns={columns(false)} data={rows} onRowClick={open} />)
    bodyRows()[0].focus()
    await user.keyboard('{Control>}{Enter}{/Control}')
    expect(open).not.toHaveBeenCalled()
  })

  it('are described as opening on Enter, and show a keyboard focus outline', () => {
    render(<DataTable columns={columns(false)} data={rows} onRowClick={vi.fn()} />)
    const row = bodyRows()[0]
    const hint = document.getElementById(row.getAttribute('aria-describedby') ?? '')
    expect(hint?.textContent).toBe('Press Enter to open')
    expect(row.className).toContain('focus-visible:[&>td]:shadow-[inset_0_2px_0_var(--ring)')
  })

  it('without onRowClick stay out of the tab order and take no key handler', async () => {
    const user = userEvent.setup()
    render(<DataTable columns={columns(false)} data={rows} />)
    const row = bodyRows()[0]
    expect(row.tabIndex).toBe(-1)
    expect(row.hasAttribute('aria-describedby')).toBe(false)
    expect(document.querySelector('[data-slot="row-open-hint"]')).toBeNull()
    await user.tab()
    expect(document.activeElement).not.toBe(row)
  })

  it('whose name is a RowNameLink leave the tab stop to the link', async () => {
    const user = userEvent.setup()
    const open = vi.fn()
    render(<DataTable columns={linkColumns(open)} data={rows} onRowClick={open} />)
    const row = bodyRows()[0]
    expect(row.tabIndex).toBe(-1)
    const link = within(row).getByRole('link', { name: 'alpha' })
    expect(link.tabIndex).toBe(0)
    link.focus()
    await user.keyboard('{Enter}')
    // The link is the control; the row does not open a second time.
    expect(open).toHaveBeenCalledTimes(1)
  })
})

describe('automatic phone cards that open on tap', () => {
  beforeEach(() => setWidth(390))

  it('are tab stops, and Enter opens the focused card', async () => {
    const user = userEvent.setup()
    const open = vi.fn()
    const { container } = render(<DataTable columns={columns()} data={rows} onRowClick={open} />)
    const cards = container.querySelectorAll<HTMLElement>('[data-slot="mobile-card"]')
    expect(cards).toHaveLength(2)
    expect(cards[0].tabIndex).toBe(0)
    cards[1].focus()
    await user.keyboard('{Enter}')
    expect(open).toHaveBeenCalledWith(rows[1])
    // The card's menu keeps its own keys.
    within(cards[0]).getByRole('button', { name: 'Actions for alpha' }).focus()
    await user.keyboard('{Enter}')
    expect(open).toHaveBeenCalledTimes(1)
  })

  it('without onRowClick are not in the tab order', () => {
    const { container } = render(<DataTable columns={columns()} data={rows} />)
    const card = container.querySelector<HTMLElement>('[data-slot="mobile-card"]')!
    expect(card.tabIndex).toBe(-1)
  })
})

describe('PersonPhoneCard that opens on tap', () => {
  it('is a tab stop and opens on Enter; without onOpen it is not', async () => {
    const user = userEvent.setup()
    const open = vi.fn()
    const { container } = render(
      <>
        <PersonPhoneCard title="Example Person" onOpen={open} />
        <PersonPhoneCard title="Read only" />
      </>
    )
    const [opens, still] = container.querySelectorAll<HTMLElement>('[data-slot="mobile-card"]')
    expect(opens.tabIndex).toBe(0)
    expect(still.tabIndex).toBe(-1)
    opens.focus()
    await user.keyboard('{Enter}')
    expect(open).toHaveBeenCalledOnce()
  })
})
