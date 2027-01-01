/**
 * A list sits on its own surface (ui-style-contract, "The list surface"): the
 * table frame and the phone card list are the card surface with the card
 * radius, rows are divided by the light line, and the frame names that surface
 * (`--dt-surface`) so the sticky header and the pinned columns are filled with
 * the same colour as the rows.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable } from '../data-table'
import { Table } from '@/components/ui/table'

type Row = { id: string; name: string }
const columns: ColumnDef<Row>[] = [{ accessorKey: 'name', header: 'Name' }]
const data: Row[] = [{ id: '1', name: 'www.example.com' }]

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const initialWidth = window.innerWidth
const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

const SURFACE = ['bg-card', 'rounded-lg', 'border', '[--dt-surface:var(--card)]']

afterEach(() => setWidth(initialWidth))

describe('list surface', () => {
  it('frames the table on the card surface and names it', () => {
    const { container } = render(<DataTable columns={columns} data={data} />)
    expect(container.querySelector('[data-density]')).toHaveClass(...SURFACE)
    // The sticky header reads the surface the frame names.
    expect(screen.getByRole('columnheader', { name: 'Name' }).className).toContain(
      'bg-[var(--dt-surface,var(--background))]'
    )
  })

  it('frames the phone card list on the same surface', () => {
    setWidth(390)
    const { container } = render(<DataTable columns={columns} data={data} mobileCards />)
    const frame = container.querySelector('[data-slot="mobile-card"]')?.closest('.overflow-hidden')
    expect(frame).toHaveClass(...SURFACE, 'divide-y', 'divide-border-subtle')
  })

  it('gives a hand-framed table the same rows', () => {
    const { container } = render(<Table />)
    // It follows the corners of whatever frames it.
    expect(container.querySelector('[data-slot="table-container"]')).toHaveClass(
      'bg-card',
      'rounded-[inherit]'
    )
  })
})
