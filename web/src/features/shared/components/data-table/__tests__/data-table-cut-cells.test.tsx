/**
 * A cell that can be too wide for its column (a due date with a mark, a task
 * count) ends in an ellipsis, never a hard clip.
 */
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { CELL_CONTROL_WHOLE_CLASS, DataTable } from '../data-table'

type Row = { id: string; name: string; due: string; owner: string }
const columns: ColumnDef<Row>[] = [
  { accessorKey: 'name', header: 'Name', meta: { kind: 'name', label: 'Name' } },
  { accessorKey: 'due', header: 'Due', meta: { kind: 'due', label: 'Due' } },
  {
    accessorKey: 'owner',
    header: 'Owner',
    meta: { kind: 'owner', label: 'Owner', hideBelow: 5000 },
  },
]
const rows: Row[] = [{ id: '1', name: 'alpha', due: 'Apr 29, 2026, 23 d overdue', owner: 'Sam' }]

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function renderTable() {
  return render(
    <DataTable
      columns={columns}
      data={rows}
      getRowId={(r) => r.id}
      pagination={{ pageIndex: 0, pageSize: 25 }}
      onPaginationChange={() => {}}
    />
  )
}

describe('DataTable cut cells', () => {
  it('truncates a paragraph under a name, not only the divs of a cell', () => {
    // /scope: "Covers <host> only" under a 40-letter host was cut bare by the
    // cell's box (a <p> is no truncating box of its own).
    render(
      <DataTable
        columns={[
          {
            accessorKey: 'name',
            header: 'Name',
            meta: { kind: 'name', label: 'Name' },
            cell: ({ row }) => (
              <div>
                <p data-testid="sub">Covers {row.original.name} only</p>
              </div>
            ),
          },
        ]}
        data={rows}
        getRowId={(r) => r.id}
        pagination={{ pageIndex: 0, pageSize: 25 }}
        onPaginationChange={() => {}}
      />
    )
    const td = screen.getAllByTestId('sub')[0].closest('td')!
    expect(td.className).toContain('[&_p]:truncate')
  })

  it('ends a fixed-width cell in an ellipsis instead of clipping it', () => {
    renderTable()
    const cell = screen.getAllByText('Apr 29, 2026, 23 d overdue')[0].closest('td')!
    expect(cell.className).toContain('overflow-hidden')
    expect(cell.className).toContain('text-ellipsis')
  })

  it('does not put the ellipsis on the name cell, which truncates its own link', () => {
    renderTable()
    const cell = screen.getAllByText('alpha')[0].closest('td')!
    expect(cell.className).not.toContain('text-ellipsis')
  })

  it('never cuts a column header: a long label wraps', () => {
    renderTable()
    const head = screen.getAllByText('Due')[0].closest('th')!
    expect(head.className).not.toContain('text-ellipsis')
    expect(head.className).toContain('whitespace-normal')
    expect(head.className).not.toContain('whitespace-nowrap')
  })

  it('keeps a date and a relative time on one line (every row is one line)', () => {
    const timed: ColumnDef<Row>[] = [
      columns[0],
      { accessorKey: 'due', header: 'Created', meta: { kind: 'date', label: 'Created' } },
      { accessorKey: 'owner', header: 'Seen', meta: { kind: 'datetime-recent', label: 'Seen' } },
    ]
    render(
      <DataTable
        columns={timed}
        data={rows}
        getRowId={(r) => r.id}
        pagination={{ pageIndex: 0, pageSize: 25 }}
        onPaginationChange={() => {}}
      />
    )
    const date = screen.getAllByText('Apr 29, 2026, 23 d overdue')[0].closest('td')!
    const seen = screen.getAllByText('Sam')[0].closest('td')!
    expect(date.className).toContain('whitespace-nowrap')
    // Content widths give a relative time its whole text; it no longer wraps.
    expect(seen.className).toContain('whitespace-nowrap')
  })

  it('keeps an owner on one line, ending in an ellipsis when cut (every row one line)', () => {
    renderTable()
    const owner = screen.getAllByText('Sam')[0].closest('td')!
    expect(owner).toHaveAttribute('data-column-kind', 'owner')
    expect(owner.className).not.toContain('whitespace-normal')
    expect(owner.className).toContain('whitespace-nowrap')
    expect(owner.className).toContain('text-ellipsis')
  })

  it('leaves a pinned cell unclipped so its edge shadow stays visible', () => {
    const pinned: ColumnDef<Row>[] = [
      { accessorKey: 'name', header: 'Name', meta: { kind: 'asset', pin: 'start', label: 'Name' } },
      ...columns.slice(1),
    ]
    render(
      <DataTable
        columns={pinned}
        data={rows}
        getRowId={(r) => r.id}
        pagination={{ pageIndex: 0, pageSize: 25 }}
        onPaginationChange={() => {}}
      />
    )
    const cell = screen.getAllByText('alpha')[0].closest('td')!
    expect(cell.className).toContain('sticky')
    expect(cell.className).not.toContain('overflow-hidden')
    // Clipped with a margin as wide as the shadow, so a long value cannot
    // paint over the next cell (cycles and business services at 1440 px with
    // a 4,000-character name).
    expect(cell.className).toContain('overflow-clip')
    expect(cell.className).toContain('[overflow-clip-margin:0.75rem]')
    expect(cell.className).toContain('text-ellipsis')
  })

  it('cuts the first column a table pins by default when it has no kind', () => {
    const plain: ColumnDef<Row>[] = [
      { accessorKey: 'name', header: 'Name' },
      { accessorKey: 'due', header: 'Due', meta: { kind: 'due', label: 'Due' } },
    ]
    render(
      <DataTable
        columns={plain}
        data={rows}
        getRowId={(r) => r.id}
        pagination={{ pageIndex: 0, pageSize: 25 }}
        onPaginationChange={() => {}}
      />
    )
    const cell = screen.getAllByText('alpha')[0].closest('td')!
    if (cell.className.includes('sticky')) expect(cell.className).toContain('overflow-clip')
    else expect(cell.className).toContain('overflow-hidden')
  })
  it('keeps a switch whole in a one-line cell, with the box around it', () => {
    // /scans Schedule at 1440 and 1280: the plain box around the switch (its
    // spinner overlay) became a truncating box, shrank, and squeezed the
    // switch to a half moon.
    render(
      <DataTable
        columns={[
          columns[0],
          {
            accessorKey: 'due',
            header: 'Schedule',
            meta: { kind: 'text', label: 'Schedule' },
            cell: () => (
              <div className="flex min-w-0 items-center gap-2">
                <div className="relative">
                  <button type="button" role="switch" aria-checked="true" aria-label="on" />
                </div>
                <span>Daily</span>
              </div>
            ),
          },
        ]}
        data={rows}
        getRowId={(r) => r.id}
        pagination={{ pageIndex: 0, pageSize: 25 }}
        onPaginationChange={() => {}}
      />
    )
    const td = screen.getAllByRole('switch', { name: 'on' })[0].closest('td')!
    for (const rule of CELL_CONTROL_WHOLE_CLASS.split(' ')) expect(td.className).toContain(rule)
    // The rules name the control and the box that only wraps it.
    expect(CELL_CONTROL_WHOLE_CLASS).toContain(
      ':has(>:is([role=switch],[role=checkbox],[role=radio]))]:shrink-0'
    )
    expect(CELL_CONTROL_WHOLE_CLASS).toContain(
      ':has(>:is([role=switch],[role=checkbox],[role=radio]))]:overflow-visible'
    )
    expect(CELL_CONTROL_WHOLE_CLASS).toContain('[role=radio])]:max-w-none')
  })
})
