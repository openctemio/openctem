import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { WidgetView } from '../components/widget-view'
import type { WidgetValue } from '../api/widget-data'

const widget = (metric: string, viz: string) => ({
  widget_type: 'metric',
  config: {
    v: 2,
    id: 'w1',
    data: { kind: 'metric', metric, filter: {}, time: {} },
    viz: { type: viz, options: {} },
  },
})

const items = (rows: number, total?: number): WidgetValue =>
  ({
    id: 'w1',
    index: 0,
    widget_type: 'metric',
    metric: 'fix.next',
    state: 'ready',
    shape: 'items',
    viz: undefined,
    drill: '/findings?priority_class=P0,P1,P2',
    items: {
      total,
      rows: Array.from({ length: rows }, (_, i) => ({
        id: `f${i}`,
        title: `Finding ${i}`,
        severity: 'high',
        priority_class: 'P1',
        kev: false,
      })),
    },
  }) as unknown as WidgetValue

describe('WidgetView items', () => {
  it('viz table draws the findings table with the count, filters and footer', () => {
    render(<WidgetView widget={widget('fix.next', 'table')} value={items(2, 791)} />)
    expect(screen.getByTestId('items-table')).toBeInTheDocument()
    expect(screen.getByTestId('widget-count')).toHaveTextContent('791')
    expect(screen.getAllByTestId('items-table-filter').map((c) => c.textContent)).toEqual([
      'Open',
      'Priority P0–P2',
    ])
    expect(screen.getByTestId('items-table-footer')).toHaveTextContent('Top 2 of 791')
  })

  it('viz list keeps the list', () => {
    render(<WidgetView widget={widget('fix.next', 'list')} value={items(2, 791)} />)
    expect(screen.queryByTestId('items-table')).toBeNull()
    expect(screen.queryByTestId('widget-count')).toBeNull()
  })
})

describe('WidgetView change of the open count', () => {
  const net = (since?: string): WidgetValue =>
    ({
      id: 'w1',
      index: 0,
      widget_type: 'metric',
      metric: 'flow.new_vs_fixed',
      state: 'ready',
      shape: 'time_series',
      change_known_since: since,
      series: {
        bucket: 'day',
        series: [{ key: 'opened', points: [{ t: '2026-12-26', v: 3 }] }],
        totals: { opened: 3, fixed: 0, net: 3 },
      },
    }) as unknown as WidgetValue

  it('says from when it is complete when the period began earlier', () => {
    render(
      <WidgetView
        widget={widget('flow.new_vs_fixed', 'diverging')}
        value={net('2026-12-26T12:00:00Z')}
      />
    )
    expect(screen.getByText(/Complete from Dec 26, 2026/)).toBeInTheDocument()
  })

  it('says nothing when the whole period is known', () => {
    render(<WidgetView widget={widget('flow.new_vs_fixed', 'diverging')} value={net()} />)
    expect(screen.queryByText(/Complete from/)).toBeNull()
  })
})

describe('WidgetView with an older figure of its own', () => {
  const HOUR = 3_600_000
  const at = (h: number) => new Date(Date.now() - h * HOUR).toISOString()

  it('keeps the figure and says when it is from', () => {
    const now = at(0)
    render(
      <WidgetView
        widget={widget('fix.next', 'table')}
        value={{ ...items(2, 791), figures_at: at(3) } as WidgetValue}
        asOf={now}
        pageAsOf={now}
      />
    )
    expect(screen.getByTestId('items-table')).toBeInTheDocument()
    expect(screen.getByText(/Updated 3 hours ago/)).toBeInTheDocument()
    expect(screen.getByText(/Stale for 3/)).toBeInTheDocument()
  })

  it('says nothing about a figure as new as the dashboard', () => {
    const now = at(0)
    render(
      <WidgetView
        widget={widget('fix.next', 'table')}
        value={items(2, 791)}
        asOf={now}
        pageAsOf={now}
      />
    )
    expect(screen.queryByText(/Updated/)).toBeNull()
  })
})
