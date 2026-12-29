/**
 * A name column is sized by its floor and the room left, never by its text:
 * a long task or campaign title is cut by its ellipsis instead of widening the
 * table past its frame (acceptance 3: the Deadline and Due columns of
 * /remediation/tasks and /remediation/campaigns were cut at 1440 px).
 */
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable, NAME_SIZED_BY_FLOOR } from '../data-table'

type Row = { id: string; name: string }
const columns: ColumnDef<Row>[] = [
  { accessorKey: 'name', header: 'Name', meta: { kind: 'name', label: 'Name' } },
]

describe('DataTable name column', () => {
  it('is sized by its floor even without meta.minWidth', () => {
    const { container } = render(
      <DataTable
        columns={columns}
        data={[{ id: '1', name: 'x'.repeat(200) }]}
        getRowId={(r) => r.id}
      />
    )
    const cell = container.querySelector('tbody td') as HTMLElement
    expect(cell.className).toContain('[contain:inline-size]')
  })

  // jsdom lays nothing out, so the rule itself is what is checked: a button
  // shrinks to its text, the containment above counts that text as nothing,
  // and without a width of its own the name is 0 px wide (a blank cell).
  it('gives a name that is a bare button the width of its cell', () => {
    const named: ColumnDef<Row>[] = [
      {
        accessorKey: 'name',
        header: 'Name',
        meta: { kind: 'name', label: 'Name' },
        cell: ({ row }) => <button type="button">{row.original.name}</button>,
      },
    ]
    const { container } = render(
      <DataTable columns={named} data={[{ id: '1', name: 'Open me' }]} getRowId={(r) => r.id} />
    )
    const cell = container.querySelector('tbody td') as HTMLElement
    const button = cell.querySelector(':scope > button')
    expect(button).toHaveTextContent('Open me')
    const rules = cell.className.split(/\s+/)
    expect(rules).toContain('[&>*]:[contain:inline-size]')
    expect(rules).toContain('[&>button]:w-full')
    expect(NAME_SIZED_BY_FLOOR.split(' ')).toEqual(
      expect.arrayContaining(['[&>*]:[contain:inline-size]', '[&>button]:w-full'])
    )
  })

  // The state before the rows are measured, as while they load (jsdom measures
  // nothing). Without a floor the column is as wide as its padding: 12 px.
  it.each([true, false])(
    'keeps its floor when the page freezes it itself (loading: %s)',
    (loading) => {
      const pinned: ColumnDef<Row>[] = [
        {
          accessorKey: 'name',
          header: 'Name',
          meta: { kind: 'name', pin: 'start', label: 'Name' },
        },
        { accessorKey: 'id', header: 'ID', meta: { kind: 'id', label: 'ID' } },
      ]
      const { container } = render(
        <DataTable
          columns={pinned}
          data={loading ? [] : [{ id: '1', name: 'x'.repeat(200) }]}
          isLoading={loading}
          getRowId={(r) => r.id}
        />
      )
      const [name, id] = container.querySelectorAll('thead th')
      expect(name.className).toContain('min-w-[min(12rem,36vw)]')
      expect(id.className).not.toContain('min-w-[min(12rem,36vw)]')
    }
  )
})
