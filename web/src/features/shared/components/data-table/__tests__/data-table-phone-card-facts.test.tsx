/**
 * The automatic phone card never drops or unlabels a fact the desktop row
 * shows (UI review 2026-12-07, class "phone card drops or unlabels facts"):
 * - a column marked `cardFact` keeps a labelled field even past the card's
 *   two field places (the indicators list dropped Confidence and Last seen);
 * - an `owner` or `text` column on the subtitle line carries its label (a
 *   campaign task's owner and a sensor product's latest release stood bare),
 *   while an `asset` or `id` subtitle says what it is and stands bare.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import type { ColumnKind } from '../column-meta'
import { DataTable } from '../data-table'

type Row = {
  id: string
  value: string
  type: string
  source: string
  confidence: string
  lastSeen: string
  owner: string
}

const row: Row = {
  id: '1',
  value: 'c2.example.com',
  type: 'Domain',
  source: 'Manual',
  confidence: '80%',
  lastSeen: '2 h ago',
  owner: 'Blue team',
}

const col = (
  id: keyof Row,
  label: string,
  meta: { kind?: ColumnKind; cardFact?: boolean } = {}
): ColumnDef<Row> => ({
  id,
  header: label,
  meta: { label, ...meta },
  cell: ({ row: r }) => <span>{r.original[id]}</span>,
})

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

beforeEach(() => setWidth(390))
afterEach(() => setWidth(1440))

const fieldLabels = (container: HTMLElement) =>
  Array.from(container.querySelectorAll<HTMLElement>('[data-slot="mobile-card-field"]')).map(
    (f) => f.querySelector('dt')?.textContent
  )

const slot = (container: HTMLElement, name: string) =>
  container.querySelector<HTMLElement>(`[data-slot="mobile-card-${name}"]`)

describe('automatic phone card: facts', () => {
  it('keeps every fact, labelled, past the two field places', () => {
    const { container } = render(
      <DataTable
        columns={[
          col('value', 'Value', { kind: 'name' }),
          col('type', 'Type', { cardFact: true }),
          col('source', 'Source', { cardFact: true }),
          col('confidence', 'Confidence', { cardFact: true }),
          col('lastSeen', 'Last seen', { cardFact: true }),
        ]}
        data={[row]}
        getRowId={(r) => r.id}
      />
    )
    expect(fieldLabels(container)).toEqual(['Type', 'Source', 'Confidence', 'Last seen'])
  })

  it('gives facts the places first; the other columns fill what is left', () => {
    const { container } = render(
      <DataTable
        columns={[
          col('value', 'Value', { kind: 'name' }),
          col('type', 'Type'),
          col('source', 'Source'),
          col('lastSeen', 'Last seen', { cardFact: true }),
        ]}
        data={[row]}
        getRowId={(r) => r.id}
      />
    )
    // Shown in column order: the one fact and the first other column.
    expect(fieldLabels(container)).toEqual(['Type', 'Last seen'])
  })

  it('keeps a fact that says nothing, with its label and the shared empty mark', () => {
    const { container } = render(
      <DataTable
        columns={[
          col('value', 'Value', { kind: 'name' }),
          col('type', 'Type', { cardFact: true }),
          col('lastSeen', 'Last seen', { cardFact: true }),
        ]}
        data={[{ ...row, lastSeen: '' }]}
        getRowId={(r) => r.id}
      />
    )
    expect(fieldLabels(container)).toEqual(['Type', 'Last seen'])
    const lastSeen = container.querySelector('[data-column="lastSeen"] dd')
    expect(lastSeen?.querySelector('[data-slot="empty-cell"]')).not.toBeNull()
  })

  it('labels an owner or a text on the subtitle line', () => {
    for (const kind of ['owner', 'text'] as const) {
      const { container, unmount } = render(
        <DataTable
          columns={[col('value', 'Task', { kind: 'name' }), col('owner', 'Owner', { kind })]}
          data={[row]}
          getRowId={(r) => r.id}
        />
      )
      const label = slot(container, 'subtitle-label')
      expect(label?.textContent).toBe('Owner')
      // The value keeps its own slot and text (measured, clamped, titled).
      expect(slot(container, 'subtitle')?.textContent).toBe('Blue team')
      expect(slot(container, 'subtitle-row')?.contains(slot(container, 'subtitle'))).toBe(true)
      unmount()
    }
  })

  it('leaves an asset or an id on the subtitle line bare', () => {
    for (const kind of ['asset', 'id'] as const) {
      const { container, unmount } = render(
        <DataTable
          columns={[col('value', 'Finding', { kind: 'name' }), col('owner', 'Asset', { kind })]}
          data={[row]}
          getRowId={(r) => r.id}
        />
      )
      expect(slot(container, 'subtitle')?.textContent).toBe('Blue team')
      expect(slot(container, 'subtitle-label')).toBeNull()
      unmount()
    }
  })
})
