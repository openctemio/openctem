/**
 * Header sort targets never reach into the next header cell.
 *
 * A sortable header is a ghost button whose negative inline margin keeps its
 * label on the column's edge. When that bleed is wider than the header cell's
 * own inline padding, an end-aligned header (a number, a date) that reaches
 * its cell's end and a start-aligned header after it are drawn over each
 * other ("Assets" over "Risk score", "Time" over "Action"). The bleed must
 * stay strictly inside the padding so two neighbouring targets keep a gap.
 *
 * Also: an end-aligned column whose widest content is its header (label, sort
 * arrow, padding) is never sized below that header when room is short.
 */
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable } from '../data-table'
import { DataTableColumnHeader } from '../data-table-column-header'
import { allocateColumnWidths, type SizingColumn } from '../column-sizing'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

type Row = { id: string; name: string; assets: number; risk: string }
const columns: ColumnDef<Row>[] = [
  {
    accessorKey: 'name',
    header: ({ column }) => <DataTableColumnHeader column={column} title="Name" />,
    meta: { kind: 'name', label: 'Name' },
  },
  {
    accessorKey: 'assets',
    header: ({ column }) => <DataTableColumnHeader column={column} title="Assets" />,
    meta: { kind: 'number', label: 'Assets' },
  },
  {
    accessorKey: 'risk',
    header: ({ column }) => <DataTableColumnHeader column={column} title="Risk score" />,
    meta: { kind: 'text', label: 'Risk score' },
  },
  {
    accessorKey: 'id',
    header: ({ column }) => <DataTableColumnHeader column={column} title="Id" />,
    meta: { kind: 'id', label: 'Id' },
  },
]
const rows: Row[] = [{ id: '1', name: 'alpha', assets: 4, risk: 'high' }]

/** Tailwind spacing class value in px (1 step = 4 px); 0 when absent. */
function spacing(classes: string, prefix: string): number {
  const m = classes.split(/\s+/).find((c) => c.startsWith(`${prefix}-`))
  if (!m) return 0
  const v = m.slice(prefix.length + 1)
  return Number(v) * 4
}

describe('header sort target bleed', () => {
  it('stays inside the header cell padding for every sortable header', () => {
    render(<DataTable columns={columns} data={rows} />)
    const buttons = Array.from(
      document.querySelectorAll<HTMLButtonElement>('thead [data-slot=sort-button]')
    )
    expect(buttons.length).toBe(4)
    for (const button of buttons) {
      const th = button.closest('th') as HTMLElement
      // The cell pads 6 px between columns (12 px at the row's ends).
      const pad = spacing(th.className, 'px')
      expect(pad, th.className).toBeGreaterThan(0)
      const bleed = spacing(button.className, '-mx')
      const inner = spacing(button.className, 'px')
      // Label stays on the column's edge: the bleed equals the button's padding.
      expect(bleed, button.className).toBe(inner)
      // Strictly inside: neighbouring targets keep a gap of 2 x (pad - bleed).
      expect(bleed, `${button.textContent}: bleed ${bleed} vs cell padding ${pad}`).toBeLessThan(
        pad
      )
    }
  })

  it('keeps an end-aligned header whole (label, arrow, padding) when room is short', () => {
    // "Assets" header: label 44 + gap 4 + arrow 14 + cell padding 12 + slack 4.
    const header = 44 + 4 + 14 + 12 + 4
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 600 },
      { id: 'assets', kind: 'number', natural: header },
      { id: 'risk', kind: 'text', natural: 120 },
      { id: 'seen', kind: 'date', natural: 112 },
    ]
    for (const frame of [1200, 700, 500, 300]) {
      const widths = allocateColumnWidths(cols, frame, 1280)!
      expect(widths.get('assets'), `frame ${frame}`).toBeGreaterThanOrEqual(header)
    }
  })
})
