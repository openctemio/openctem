/**
 * Widths measured before the web fonts load are those of the wider fallback
 * font, and content widths only grow afterwards: a date column kept 20 px
 * past its date, a title 100 px past its longest name (layout-matrix
 * evidence 2026-11-30). When the fonts are ready the table measures again
 * from scratch, so a column can also shrink back to its content, once.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'

let pass = 0
vi.mock('../measure-columns', () => ({
  // First pass: the fallback font (wider); later passes: the web font.
  measureColumns: () => ({
    widths: new Map([
      ['name', pass === 0 ? 300 : 200],
      ['when', pass++ === 0 ? 140 : 110],
    ]),
    rows: true,
    uncut: new Set<string>(),
  }),
}))

import { DataTable } from '../data-table'

type Row = { id: string; name: string; when: string }
const columns: ColumnDef<Row>[] = [
  { accessorKey: 'name', header: 'Name', meta: { kind: 'name', label: 'Name' } },
  { accessorKey: 'when', header: 'When', meta: { kind: 'date', label: 'When' } },
]
const rows: Row[] = [{ id: '1', name: 'nightly', when: 'Nov 30, 2026' }]

const listeners = new Set<() => void>()
beforeEach(() => {
  pass = 0
  listeners.clear()
  Object.defineProperty(document, 'fonts', {
    configurable: true,
    value: {
      status: 'loaded',
      ready: Promise.resolve(),
      addEventListener: (_: string, fn: () => void) => listeners.add(fn),
      removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
    },
  })
})
afterEach(() => {
  Reflect.deleteProperty(document, 'fonts')
})

const natural = (name: RegExp) =>
  screen
    .getAllByRole('columnheader')
    .find((h) => name.test(h.textContent ?? ''))!
    .getAttribute('data-natural-width')

describe('content widths and web fonts', () => {
  it('measures again from scratch when the fonts load: a column may shrink', () => {
    render(<DataTable columns={columns} data={rows} mobileCards={false} getRowId={(r) => r.id} />)
    expect(natural(/^When/)).toBe('140')
    act(() => listeners.forEach((fn) => fn()))
    expect(natural(/^When/)).toBe('110')
    expect(natural(/^Name/)).toBe('200')
  })

  it('keeps widths steady on any other measure (they only grow)', () => {
    const { rerender } = render(
      <DataTable columns={columns} data={rows} mobileCards={false} getRowId={(r) => r.id} />
    )
    expect(natural(/^When/)).toBe('140')
    rerender(
      <DataTable columns={columns} data={[...rows]} mobileCards={false} getRowId={(r) => r.id} />
    )
    expect(natural(/^When/)).toBe('140')
  })
})
