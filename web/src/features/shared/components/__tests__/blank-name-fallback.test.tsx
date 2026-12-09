/**
 * A blank name never leaves a blank row, card or sheet title (UI review
 * 2026-12-07: workflows, priority rules, credentials, pentest templates,
 * mappings and a custom role with an empty name showed nothing to read or
 * click). Every shared part that prints a record's name shows muted words
 * instead: the page's own ("Untitled rule") or "Untitled".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { RowNameLink } from '../row-name-link'
import { StackedCell } from '../stacked-cell'
import { DetailHeader, DetailSheet } from '../detail-sheet-layout'
import { DataTable } from '../data-table/data-table'
import { isBlankName, NameOrUntitled } from '../name-or-untitled'

const BLANKS = ['', '   ']

const fallbackOf = (c: HTMLElement) => c.querySelector('[data-slot="name-fallback"]')

describe('isBlankName', () => {
  it('is true for nothing, empty and spaces only, false for a name or an element', () => {
    for (const v of [null, undefined, false, '', '   ', '\t\n']) expect(isBlankName(v)).toBe(true)
    for (const v of ['a', ' a ', 0, <span key="x">x</span>]) expect(isBlankName(v)).toBe(false)
  })
})

describe('NameOrUntitled', () => {
  it('returns a real name as it is, with no wrapper', () => {
    const { container } = render(<NameOrUntitled name="Nightly" fallback="Untitled rule" />)
    expect(container.innerHTML).toBe('Nightly')
  })
})

describe.each(BLANKS)('a blank name (%j)', (blank) => {
  it('RowNameLink shows the muted fallback as its text and title', () => {
    const { container } = render(
      <RowNameLink href="/x" onOpen={() => {}} fallback="Untitled rule">
        {blank}
      </RowNameLink>
    )
    const link = screen.getByRole('link')
    expect(link).toHaveTextContent('Untitled rule')
    expect(link).toHaveAttribute('title', 'Untitled rule')
    expect(fallbackOf(container)).toHaveClass('text-muted-foreground')
  })

  it('RowNameLink without a fallback says "Untitled"', () => {
    render(
      <RowNameLink href="/x" onOpen={() => {}}>
        {blank}
      </RowNameLink>
    )
    expect(screen.getByRole('link')).toHaveTextContent('Untitled')
  })

  it('StackedCell shows the fallback on its top line', () => {
    const { container } = render(
      <StackedCell primary={blank} secondary="Raises internet-facing" fallback="Untitled rule" />
    )
    const top = container.querySelector('[data-slot="stacked-cell-primary"]')!
    expect(top).toHaveTextContent('Untitled rule')
    expect(fallbackOf(container)).toHaveClass('text-muted-foreground')
  })

  it('StackedCell without a fallback says "Untitled"', () => {
    const { container } = render(<StackedCell truncate primary={blank} />)
    const top = container.querySelector('[data-slot="stacked-cell-primary"]')!
    expect(top).toHaveTextContent('Untitled')
    expect(top).not.toHaveAttribute('title')
  })

  it('DetailHeader titles the sheet with the fallback', () => {
    render(
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title={blank} titleFallback="Untitled template" onClose={() => {}} />}
      >
        body
      </DetailSheet>
    )
    expect(screen.getByRole('dialog', { name: 'Untitled template' })).toBeInTheDocument()
  })
})

type Row = { id: string; name: string; env: string }

const columns: ColumnDef<Row>[] = [
  {
    accessorKey: 'name',
    header: 'Name',
    meta: { kind: 'name', label: 'Name' },
    // A page that prints the raw name, as several lists did.
    cell: ({ row }) => <p className="truncate font-medium">{row.original.name}</p>,
  },
  { accessorKey: 'env', header: 'Environment', meta: { kind: 'status', label: 'Environment' } },
]

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

describe('DataTable phone card', () => {
  beforeEach(() => setWidth(390))
  afterEach(() => {
    setWidth(1440)
    vi.restoreAllMocks()
  })

  it.each(BLANKS)('titles a card whose name cell draws nothing (%j)', (blank) => {
    const { container } = render(
      <DataTable columns={columns} data={[{ id: '1', name: blank, env: 'Production' }]} />
    )
    const title = container.querySelector('[data-slot="mobile-card-title"]')!
    expect(title).toHaveTextContent('Untitled')
    expect(fallbackOf(title as HTMLElement)).toHaveClass('text-muted-foreground')
  })

  it('keeps a real name cell as it is', () => {
    const { container } = render(
      <DataTable columns={columns} data={[{ id: '1', name: 'Web', env: 'Production' }]} />
    )
    const title = container.querySelector('[data-slot="mobile-card-title"]')!
    expect(title.textContent).toBe('Web')
    expect(fallbackOf(title as HTMLElement)).toBeNull()
  })
})
