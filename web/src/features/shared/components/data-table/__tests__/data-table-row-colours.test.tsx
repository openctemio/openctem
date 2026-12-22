/**
 * One source for a row's hover, focus and selected colours (owner report
 * 2026-12-22: on /campaigns the hovered row had two backgrounds, the pinned
 * name cell and the rest). The row takes TableRow's `--hov` and `--sel`; the
 * pinned cell repeats the same two tokens over an opaque surface, so it can
 * never drift from the row, light or dark.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable, PINNED_CELL_CLASS } from '../data-table'

type Row = { id: string; name: string; other: string }
const columns: ColumnDef<Row>[] = [
  { accessorKey: 'name', header: 'Name', meta: { kind: 'name', pin: 'start', label: 'Name' } },
  { accessorKey: 'other', header: 'Other', meta: { kind: 'text', label: 'Other' } },
]

describe('row state colours', () => {
  it('the row has no hover colour of its own, so it takes the table row token', () => {
    const { container } = render(
      <DataTable
        columns={columns}
        data={[{ id: '1', name: 'a', other: 'b' }]}
        getRowId={(r) => r.id}
        onRowClick={() => {}}
      />
    )
    const row = container.querySelector('tbody tr') as HTMLElement
    const rules = row.className.split(/\s+/)
    expect(rules).toContain('hover:bg-hov')
    expect(rules.filter((c) => /^hover:bg-/.test(c))).toEqual(['hover:bg-hov'])
  })

  it('the pinned cell repeats the row tokens, not a colour of its own', () => {
    expect(PINNED_CELL_CLASS).toContain(
      'group-hover/row:bg-[linear-gradient(var(--hov),var(--hov))]'
    )
    expect(PINNED_CELL_CLASS).toContain(
      'group-focus-within/row:bg-[linear-gradient(var(--hov),var(--hov))]'
    )
    expect(PINNED_CELL_CLASS).toContain(
      'group-data-[state=selected]/row:bg-[linear-gradient(var(--sel),var(--sel))]'
    )
    expect(PINNED_CELL_CLASS).not.toContain('color-mix')
  })

  it('the shared table source keeps one hover colour', () => {
    const src = readFileSync(join(__dirname, '..', 'data-table.tsx'), 'utf8')
    expect(src).not.toMatch(/hover:bg-muted/)
    expect(src).not.toMatch(/color-mix\(in_srgb,var\(--foreground\)_[47]%/)
  })
})
