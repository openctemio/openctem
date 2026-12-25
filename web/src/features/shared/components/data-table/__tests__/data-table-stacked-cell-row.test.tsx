/**
 * A StackedCell in a table row of the default (40 px) or compact (32 px)
 * density is one line: its secondary follows the primary, muted, and gives way
 * first (decision D6). Two lines there sat 1 px from the row's edges
 * (/priority-rules, /settings/teams, console target mappings). The comfortable
 * density keeps the two lines, and so does the cell outside a table.
 */
import { describe, expect, it } from 'vitest'
import { render, within } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable, STACKED_CELL_INLINE_CLASS } from '../data-table'
import { StackedCell } from '../../stacked-cell'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

type Row = { id: string; name: string; note: string }
const columns: ColumnDef<Row>[] = [
  {
    accessorKey: 'name',
    header: 'Name',
    meta: { kind: 'name' },
    cell: ({ row }) => <StackedCell primary={row.original.name} secondary={row.original.note} />,
  },
  {
    id: 'state',
    header: 'State',
    cell: () => <StackedCell primary="Offline" secondary="last seen 3 hours ago" />,
  },
]
const data: Row[] = [{ id: '1', name: 'Block exposed admin panels', note: 'Raises P1' }]

const INLINE_RULES = [
  // the two parts on one line
  'in-data-[density=default]:[&_[data-slot=stacked-cell]]:flex',
  'in-data-[density=compact]:[&_[data-slot=stacked-cell]]:flex',
  // the secondary takes only the room left and gives way first
  'in-data-[density=default]:[&_[data-slot=stacked-cell-secondary]]:flex-[1_1_0%]',
  'in-data-[density=default]:[&_[data-slot=stacked-cell-secondary]]:truncate',
  'in-data-[density=compact]:[&_[data-slot=stacked-cell-secondary]]:truncate',
]

describe('StackedCell in a DataTable row', () => {
  it('marks its parts so the row can lay them out', () => {
    const { container } = render(<StackedCell primary="Name" secondary="Note" />)
    const cell = container.querySelector('[data-slot=stacked-cell]')
    expect(cell).not.toBeNull()
    expect(within(cell as HTMLElement).getByText('Name')).toHaveAttribute(
      'data-slot',
      'stacked-cell-primary'
    )
    expect(within(cell as HTMLElement).getByText('Note')).toHaveAttribute(
      'data-slot',
      'stacked-cell-secondary'
    )
  })

  it('is one line at the default and compact densities, never at comfortable', () => {
    for (const rule of INLINE_RULES) expect(STACKED_CELL_INLINE_CLASS).toContain(rule)
    expect(STACKED_CELL_INLINE_CLASS).not.toContain('density=comfortable')
  })

  it('cuts what the secondary holds (a wrapping block) with the line, ending in an ellipsis', () => {
    // /sensors: the reason is `<span class="block whitespace-normal">`; the
    // secondary's own truncate cut it bare (no ellipsis) at 243 of 250 px.
    const { container } = render(
      <StackedCell
        primary="Degraded"
        secondary={<span className="block whitespace-normal break-words">No local policy</span>}
      />
    )
    expect(container.querySelector('[data-slot=stacked-cell-secondary] > span')).not.toBeNull()
    for (const d of ['default', 'compact']) {
      for (const fn of ['block', 'max-w-full', 'truncate', 'whitespace-nowrap']) {
        expect(STACKED_CELL_INLINE_CLASS).toContain(
          `in-data-[density=${d}]:[&_[data-slot=stacked-cell-secondary]>*]:${fn}`
        )
      }
    }
  })

  it('lets a secondary of two lines wrap in the row, over the one-line rules', () => {
    const { container, rerender } = render(
      <StackedCell primary="web" secondary={<span>Scanned on master</span>} secondaryLines={2} />
    )
    const secondary = () => container.querySelector('[data-slot=stacked-cell-secondary]')
    for (const c of ['line-clamp-2!', 'whitespace-normal!', '[&_*]:whitespace-normal!'])
      expect(secondary()).toHaveClass(c)
    rerender(<StackedCell primary="web" secondary="1 pipeline" truncate />)
    expect(secondary()).not.toHaveClass('whitespace-normal!')
  })

  it('applies to every body cell that holds one, the name and any other column', () => {
    const { container } = render(<DataTable columns={columns} data={data} mobileCards={false} />)
    const frame = container.querySelector('[data-density]') as HTMLElement
    expect(frame).toHaveAttribute('data-density', 'default')
    for (const text of ['Block exposed admin panels', 'Offline']) {
      const td = within(frame).getByText(text).closest('td') as HTMLElement
      expect(td.querySelector('[data-slot=stacked-cell]')).not.toBeNull()
      for (const rule of INLINE_RULES) expect(td.className).toContain(rule)
    }
  })
})
