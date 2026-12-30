/**
 * The automatic phone card never ends in a blank line (UI review 2026-12-07:
 * locked programs on /programs at 390 px kept an empty field line under the
 * platform). A card whose columns have nothing to show (null, "", a lone dash,
 * the shared `EmptyCell`) has no field line at all; an empty value never takes
 * a field place, unless its column is a `cardFact`, which keeps its label and
 * shows the shared empty mark.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { EmptyCell } from '../../empty-cell'
import { DataTable } from '../data-table'

type Row = { id: string; name: string; tier: string | null; note: string | null }

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

beforeEach(() => setWidth(390))
afterEach(() => setWidth(1440))

type Empty = 'null' | 'blank' | 'dash' | 'emptyCell'

const draw = (value: string | null, empty: Empty) => {
  if (value) return <span>{value}</span>
  if (empty === 'null') return null
  if (empty === 'blank') return <span />
  if (empty === 'dash') return <span className="font-mono text-xs">-</span>
  return <EmptyCell />
}

const columns = (empty: Empty, fact = false): ColumnDef<Row>[] => [
  { accessorKey: 'name', header: 'Program', meta: { kind: 'name', label: 'Program' } },
  {
    id: 'tier',
    header: 'Max tier',
    // No kind: a `text` column would be the subtitle line, not a field.
    meta: { label: 'Max tier', ...(fact ? { cardFact: true } : {}) },
    cell: ({ row }) => draw(row.original.tier, empty),
  },
  {
    id: 'note',
    header: 'Note',
    meta: { label: 'Note' },
    cell: ({ row }) => draw(row.original.note, empty),
  },
]

const empty: Row = { id: '1', name: 'Bounty program', tier: null, note: null }

describe('automatic phone card: no blank line', () => {
  for (const kind of ['null', 'blank', 'dash', 'emptyCell'] as const) {
    it(`has no field line when every value is empty (${kind})`, () => {
      const { container } = render(
        <DataTable columns={columns(kind)} data={[empty]} getRowId={(r) => r.id} />
      )
      const card = container.querySelector('[data-slot="mobile-card"]')
      expect(card).not.toBeNull()
      expect(card?.querySelector('[data-slot="mobile-card-fields"]')).toBeNull()
      expect(card?.querySelector('dl')).toBeNull()
    })

    it(`does not give an empty value (${kind}) a field place`, () => {
      const { container } = render(
        <DataTable
          columns={columns(kind)}
          data={[{ ...empty, note: 'Scope reviewed' }]}
          getRowId={(r) => r.id}
        />
      )
      const fields = container.querySelectorAll('[data-slot="mobile-card-field"]')
      expect(Array.from(fields).map((f) => f.getAttribute('data-column'))).toEqual(['note'])
    })
  }

  it('keeps an empty cardFact with its label and the shared empty mark', () => {
    const { container } = render(
      <DataTable columns={columns('dash', true)} data={[empty]} getRowId={(r) => r.id} />
    )
    const fields = Array.from(container.querySelectorAll('[data-slot="mobile-card-field"]'))
    expect(fields.map((f) => f.querySelector('dt')?.textContent)).toEqual(['Max tier'])
    expect(fields[0].querySelector('dd [data-slot="empty-cell"]')).not.toBeNull()
    expect(fields[0].querySelector('dd')?.textContent).not.toContain('-')
  })
})
