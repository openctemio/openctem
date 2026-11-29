import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ListSettle, SettleSignal } from '../settle-group'
import { MetricStrip, type MetricStripItem } from '../metric-strip'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable } from '../data-table/data-table'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

vi.mock('@/context/bootstrap-provider', () => ({
  useBootstrapPending: () => false,
}))

/**
 * A list header shaped by its data, as on Sensors (2026-11-29): the Zone
 * coverage tile exists only when there are zones and a hint line only when
 * some sensors look abandoned, so before the data arrive the header cannot
 * know its final shape. It used to draw three tiles and no hint, then four
 * tiles and the hint: the title row moved 44 px down under the pointer.
 */
function SensorsLikeList({ data }: { data?: { zones: number; abandoned: number } }) {
  const loading = !data
  const items: MetricStripItem[] = [
    { key: 'health', label: 'Fleet health', value: 6, onClick: () => undefined },
    { key: 'attention', label: 'Needs attention', value: 2, onClick: () => undefined },
    { key: 'updates', label: 'Update available', value: 0, onClick: () => undefined },
  ]
  if (data && data.zones > 0)
    items.push({ key: 'zones', label: 'Zone coverage', value: 1, onClick: () => undefined })
  return (
    <ListSettle>
      <SettleSignal pending={loading} />
      {data && data.abandoned > 0 && <p data-testid="hint">Review them</p>}
      <MetricStrip loading={loading} items={items} />
      <div data-slot="list-title-row">All sensors</div>
    </ListSettle>
  )
}

const section = () => document.querySelector('[data-slot="settle-group"]') as HTMLElement
const drawn = () => section().className === 'contents' && !section().hasAttribute('aria-hidden')
const tiles = () =>
  Array.from(section().querySelectorAll('[data-slot="metric-label"]')).map((el) => el.textContent)

describe('ListSettle', () => {
  it('draws nothing of a header shaped by data before the data arrive', () => {
    render(<SensorsLikeList />)
    // The skeleton holds the place; the section is mounted (its requests run)
    // but neither drawn nor announced.
    expect(document.querySelector('[data-slot="list-settle-skeleton"]')).not.toBeNull()
    expect(drawn()).toBe(false)
    expect(section()).toHaveAttribute('aria-hidden', 'true')
    expect(section()).toHaveAttribute('data-pending')
  })

  it('first draws the header with its final tiles and lines', () => {
    const { rerender } = render(<SensorsLikeList />)
    expect(drawn()).toBe(false)
    rerender(<SensorsLikeList data={{ zones: 3, abandoned: 1 }} />)
    expect(drawn()).toBe(true)
    expect(document.querySelector('[data-slot="list-settle-skeleton"]')).toBeNull()
    // The tile and the hint that depend on the data are there from the first
    // frame the header is drawn in, so nothing after it moves.
    expect(tiles()).toEqual([
      'Fleet health',
      'Needs attention',
      'Update available',
      'Zone coverage',
    ])
    expect(screen.getByTestId('hint')).toBeTruthy()
  })

  it('a loading strip alone holds the section', () => {
    const tree = (loading: boolean) => (
      <ListSettle>
        <MetricStrip loading={loading} items={[{ key: 'a', label: 'A', value: 1 }]} />
      </ListSettle>
    )
    const { rerender } = render(tree(true))
    expect(drawn()).toBe(false)
    rerender(tree(false))
    expect(drawn()).toBe(true)
  })

  it('waits laid out, not hidden, so its toolbar and table can measure themselves', () => {
    render(<SensorsLikeList />)
    // `hidden` (display: none) gives every control a zero box: the toolbar
    // would fold its filters for a zero width and unfold them one frame after
    // the reveal. The section keeps its width: invisible and of no height.
    expect(section().hidden).toBe(false)
    expect(section()).toHaveClass('invisible', 'h-0', 'overflow-hidden')
  })

  it('shows the page title in the skeleton when the header is in the section', () => {
    render(
      <ListSettle header={<h1>Emerging threats</h1>}>
        <SettleSignal pending />
        <h1>Emerging threats</h1>
      </ListSettle>
    )
    // One drawn title: the skeleton's (the section's own is not drawn yet).
    const titles = screen.getAllByRole('heading', { level: 1, hidden: true })
    expect(titles).toHaveLength(2)
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
  })

  it('waits for the first rows: an empty list draws no strip (Components, 2026-11-29)', () => {
    // The strip and the toolbar of a list that turns out empty are not drawn
    // (its empty state says it): before, they showed while the rows loaded,
    // then went, and the title row jumped 96 px up.
    type Row = { id: string; name: string }
    const columns: ColumnDef<Row>[] = [
      { accessorKey: 'name', header: 'Name', meta: { kind: 'name', label: 'Name' } },
    ]
    const tree = (rows: Row[] | undefined) => (
      <ListSettle>
        <MetricStrip
          items={[{ key: 'a', label: 'Packages', value: 0, onClick: () => undefined }]}
          listFirst
          listEmpty={rows !== undefined && rows.length === 0}
        />
        <div data-slot="list-title-row">All components</div>
        <DataTable columns={columns} data={rows ?? []} isLoading={rows === undefined} />
      </ListSettle>
    )
    const { rerender } = render(tree(undefined))
    expect(drawn()).toBe(false)
    rerender(tree([]))
    expect(drawn()).toBe(true)
    expect(document.querySelector('[data-slot="metric-strip"]')).toBeNull()
  })
})
