// What a restricted viewer is sent of a breakdown: small groups in "Other",
// too little to split at all, and rows left out for being built on too few.
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { WidgetValue } from '../api/widget-data'

vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
}))
vi.mock('@/components/ui/markdown-editor', () => ({ MarkdownPreview: () => null }))
vi.mock('next/link', () => ({
  default: ({ href, children }: { href: string; children: ReactNode }) => (
    <a href={href}>{children}</a>
  ),
}))

import { widgetModel } from '../api/widget-adapter'
import { WidgetView } from '../components/widget-view'
import { barRows } from '@/components/dashboard-kit/bar-viz'
import { MatrixTable } from '@/components/dashboard-kit/table-viz'
import { HeatmapViz } from '@/components/dashboard-kit/grid-viz'

const base: WidgetValue = {
  id: 'w',
  index: 0,
  widget_type: 'metric',
  state: 'ready',
  metric: 'findings.open',
}
const spec = {
  v: 2 as const,
  id: 'w',
  data: { kind: 'metric' as const, metric: 'findings.open', filter: {}, time: {} },
  viz: { type: 'bar' as const, options: {} },
}
const NOTE = 'Rows with too few items are not shown'

describe('small groups', () => {
  it('names the server\'s "other" group in the reader\'s language', () => {
    const m = widgetModel(
      { ...base, shape: 'category', category: { rows: [{ key: 'other', value: 9 }], total: 9 } },
      spec,
      false
    )
    expect(m.result).toMatchObject({ rows: [{ key: 'other', label_key: 'dashboardKit.other' }] })
  })

  it('shows only the total when there is too little to split', () => {
    for (const v of [
      { ...base, shape: 'category' as const, category: { rows: [], total: 3, unsplit: true } },
      {
        ...base,
        shape: 'matrix' as const,
        matrix: { rows: [], cols: [], cells: [], unsplit: true, total: 3 },
      },
    ]) {
      const m = widgetModel(v, spec, false)
      expect(m.state).toBe('ready')
      expect(m.result).toMatchObject({ shape: 'scalar', value: 3 })
    }
  })

  it('says that rows were left out, also when none is left', () => {
    for (const rows of [[{ key: 'high', value: 4 }], []]) {
      const { unmount } = render(
        <WidgetView
          widget={{ widget_type: 'metric', config: spec }}
          value={{
            ...base,
            shape: 'category',
            category: { rows, total: 4, rows_left_out: true },
          }}
        />
      )
      expect(screen.getByText(NOTE)).toBeInTheDocument()
      unmount()
    }
  })

  it('keeps one "Other" row when the chart folds more rows into it', () => {
    const rows = Array.from({ length: 10 }, (_, i) => ({ key: `s${i}`, value: 10 }))
    const out = barRows(
      {
        shape: 'category',
        rows: [{ key: 'other', value: 7 }, ...rows],
        total: 107,
      },
      'Other'
    )
    expect(out.filter((r) => r.key === 'other')).toEqual([
      { key: 'other', label: 'Other', value: 37 },
    ])
  })

  it('shows the total of a line sent without its split', () => {
    const m = widgetModel(
      {
        ...base,
        shape: 'matrix',
        matrix: {
          rows: ['team-a', 'team-b'],
          cols: ['x', 'y'],
          cells: [
            [null, null],
            [9, 0],
          ],
          row_totals: [22, null],
        },
      },
      spec,
      false
    )
    const result = m.result
    if (result?.shape !== 'matrix') throw new Error('not a matrix')
    expect(result.row_totals).toEqual([22, null])
    for (const view of [
      <MatrixTable key="t" result={result} />,
      <HeatmapViz key="h" result={result} />,
    ]) {
      const { unmount } = render(view)
      expect(screen.getAllByText('Total').length).toBeGreaterThan(0)
      expect(screen.getByText('22')).toBeInTheDocument()
      unmount()
    }
  })

  it('shows the totals of columns sent without their split', () => {
    const result = {
      shape: 'matrix' as const,
      rows: [{ key: 'a', label: 'A' }],
      cols: [{ key: 'x', label: 'X' }],
      cells: [[null]],
      col_totals: [17],
    }
    render(<MatrixTable result={result} />)
    expect(screen.getByRole('rowheader', { name: 'Total' })).toBeInTheDocument()
    expect(screen.getByText('17')).toBeInTheDocument()
  })
})
