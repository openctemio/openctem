import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { DashboardView } from '../components/dashboard-view'
import type { DashboardData } from '../api/widget-data'

const stat = (id: string, metric: string) => ({
  widget_type: 'metric',
  x: 0,
  y: 0,
  w: 6,
  h: 1,
  config: {
    v: 2,
    id,
    data: { kind: 'metric', metric, filter: {}, time: {} },
    viz: { type: 'stat', options: {} },
  },
})

describe('DashboardView', () => {
  it('one malformed result does not blank the other widgets', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const data = {
      dashboard_id: 'd',
      scope: 'personal',
      restricted: true,
      facts_built_at: 'x',
      computed_at: new Date().toISOString(),
      stale: false,
      widgets: [
        // A scalar whose value is an object: the stat throws while rendering.
        {
          id: 'w_bad',
          index: 0,
          widget_type: 'metric',
          state: 'ready',
          shape: 'scalar',
          scalar: { value: { boom: true } },
        },
        {
          id: 'w_ok',
          index: 1,
          widget_type: 'metric',
          state: 'ready',
          shape: 'scalar',
          metric: 'intel.kev_open',
          scalar: { value: 7 },
        },
      ],
    } as unknown as DashboardData
    render(
      <DashboardView
        dashboard={{
          layout: [stat('w_bad', 'findings.open'), stat('w_ok', 'intel.kev_open')],
          columns: 2,
        }}
        data={data}
        loading={false}
      />
    )
    expect(screen.getByText('7')).toBeInTheDocument()
    expect(screen.getByText('KEV on your assets')).toBeInTheDocument()
    spy.mockRestore()
  })

  it('a failed request shows every widget as an error with its own title', () => {
    render(
      <DashboardView
        dashboard={{ layout: [stat('w_ok', 'intel.kev_open')], columns: 2 }}
        data={undefined}
        loading={false}
        failed
        onRetry={() => {}}
      />
    )
    expect(screen.getByText('KEV on your assets')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument()
  })

  it('an empty layout says how to add widgets', () => {
    render(
      <DashboardView dashboard={{ layout: [], columns: 2 }} data={undefined} loading={false} />
    )
    expect(screen.getByText('No widgets yet')).toBeInTheDocument()
    expect(screen.getByText('Choose Customize to add some.')).toBeInTheDocument()
  })

  it('applies the column span only at widths that have the columns (no zero-width phone widgets)', () => {
    const wide = { ...stat('w_wide', 'findings.open'), w: 12 }
    const { container } = render(
      <DashboardView dashboard={{ layout: [wide], columns: 4 }} data={undefined} loading={false} />
    )
    const cell = container.querySelector('[data-widget-index="0"]') as HTMLElement
    // An unconditional inline grid-column span on the one-column phone grid
    // creates auto-width implicit columns that collapse to zero.
    expect(cell.style.gridColumn).toBe('')
    expect(cell.style.getPropertyValue('--span')).toBe('span 4 / span 4')
    expect(cell.style.getPropertyValue('--span-sm')).toBe('span 2 / span 2')
    expect(cell.className).toContain('xl:[grid-column:var(--span)]')
    // The stored height places the widget from 640px; on a phone rows fit their content.
    expect(cell.style.gridRow).toBe('')
    expect(cell.className).toContain('sm:[grid-row:var(--row-span)]')
    expect((cell.parentElement as HTMLElement).style.gridAutoRows).toBe('')
  })

  it('sets no row floor: a widget is as tall as its content at every width', () => {
    // A 128 px floor per stored row left the CTEM loop (stored two rows tall)
    // 120 px of empty card under its tiles.
    const loop = { ...stat('w_loop', 'ctem.loop'), w: 12, h: 2 }
    const { container } = render(
      <DashboardView dashboard={{ layout: [loop], columns: 4 }} data={undefined} loading={false} />
    )
    const grid = container.querySelector('[data-columns]') as HTMLElement
    expect(grid.className).not.toMatch(/grid-auto-rows|auto-rows-/)
    expect(grid.style.getPropertyValue('--row')).toBe('')
  })
})

describe('DashboardView key figures height', () => {
  it('a key figures strip takes one row whatever height the layout stored', () => {
    const strip = { ...stat('w_kpi', 'exposure.kpis'), w: 12, h: 2 }
    const other = { ...stat('w_other', 'findings.open'), w: 12, h: 2 }
    const data = {
      dashboard_id: 'd',
      scope: 'personal',
      restricted: true,
      facts_built_at: 'x',
      computed_at: new Date().toISOString(),
      stale: false,
      widgets: [
        {
          id: 'w_kpi',
          index: 0,
          widget_type: 'metric',
          state: 'ready',
          shape: 'kpis',
          metric: 'exposure.kpis',
          kpis: { tiles: [] },
        },
        { id: 'w_other', index: 1, widget_type: 'metric', state: 'ready', shape: 'scalar' },
      ],
    } as unknown as DashboardData
    const { container } = render(
      <DashboardView
        dashboard={{ layout: [strip, other], columns: 2 }}
        data={data}
        loading={false}
      />
    )
    const rowSpan = (i: number) =>
      (container.querySelector(`[data-widget-index="${i}"]`) as HTMLElement).style.getPropertyValue(
        '--row-span'
      )
    expect(rowSpan(0)).toBe('span 1 / span 1')
    // Other widgets keep their stored height.
    expect(rowSpan(1)).toBe('span 2 / span 2')
  })
})

describe('DashboardView CTEM widgets without anything to measure', () => {
  it('crown jewels exposed and attack paths explain why, never a green 0', () => {
    const data = {
      dashboard_id: 'd',
      scope: 'personal',
      restricted: true,
      facts_built_at: 'x',
      computed_at: new Date().toISOString(),
      stale: false,
      widgets: [
        {
          id: 'w_cj',
          index: 0,
          widget_type: 'metric',
          state: 'not_measured',
          reason: 'no_crown_jewels',
          metric: 'crown_jewels.exposed',
          shape: 'scalar',
          drill: '/findings?asset_crown_jewel=true',
        },
        {
          id: 'w_p',
          index: 1,
          widget_type: 'metric',
          state: 'not_measured',
          reason: 'no_relationship_data',
          metric: 'attack_paths.to_crown_jewels',
          shape: 'paths',
          drill: '/attack-paths',
        },
      ],
    } as DashboardData
    const paths = {
      ...stat('w_p', 'attack_paths.to_crown_jewels'),
      config: {
        ...stat('w_p', 'x').config,
        data: {
          kind: 'metric',
          metric: 'attack_paths.to_crown_jewels',
          filter: {},
          time: {},
          limit: 5,
        },
        viz: { type: 'paths', options: {} },
      },
    }
    render(
      <DashboardView
        dashboard={{ columns: 2, layout: [stat('w_cj', 'crown_jewels.exposed'), paths] }}
        data={data}
        loading={false}
        failed={false}
        onRetry={() => {}}
      />
    )
    expect(screen.getByText(/no crown jewel is designated in this scope/)).toBeInTheDocument()
    expect(screen.getByText(/no asset relationships are known/)).toBeInTheDocument()
    expect(screen.queryByText('0')).toBeNull()
  })

  it('a heatmap cell opens no list: its number has no link to the widget list', () => {
    const data = {
      dashboard_id: 'd',
      scope: 'personal',
      restricted: true,
      facts_built_at: 'x',
      computed_at: new Date().toISOString(),
      stale: false,
      widgets: [
        {
          id: 'w',
          index: 0,
          widget_type: 'metric',
          state: 'ready',
          shape: 'matrix',
          metric: 'findings.age_by_severity',
          drill: '/findings?state=open',
          matrix: { rows: ['critical'], cols: ['90+'], cells: [[7]] },
        },
      ],
    } as unknown as DashboardData
    render(
      <DashboardView
        dashboard={{
          layout: [
            {
              ...stat('w', 'findings.age_by_severity'),
              config: {
                v: 2,
                id: 'w',
                data: { kind: 'metric', metric: 'findings.age_by_severity', filter: {}, time: {} },
                viz: { type: 'heatmap', options: {} },
              },
            },
          ],
          columns: 2,
        }}
        data={data}
        loading={false}
      />
    )
    expect(screen.getAllByText('7').length).toBeGreaterThan(0)
    expect(screen.queryAllByRole('link').filter((l) => l.textContent?.includes('7'))).toEqual([])
  })
})

describe('DashboardView module awareness', () => {
  const data = (reason: string) =>
    ({
      dashboard_id: 'd',
      scope: 'personal',
      restricted: false,
      facts_built_at: 'x',
      computed_at: new Date().toISOString(),
      stale: false,
      widgets: [
        {
          id: 'w_et',
          index: 0,
          widget_type: 'metric',
          state: 'unsupported',
          reason,
          metric: 'intel.emerging_threats',
        },
        {
          id: 'w_kev',
          index: 1,
          widget_type: 'metric',
          state: 'ready',
          shape: 'scalar',
          metric: 'intel.kev_open',
          scalar: { value: 4 },
        },
      ],
    }) as unknown as DashboardData
  const layout = [stat('w_et', 'intel.emerging_threats'), stat('w_kev', 'intel.kev_open')]

  it('hides a widget whose module is off and keeps the others', () => {
    const { container } = render(
      <DashboardView dashboard={{ layout, columns: 2 }} data={data('module_off')} loading={false} />
    )
    expect(screen.queryByText('Emerging threats affecting you')).toBeNull()
    expect(container.querySelector('[data-widget-index="0"]')).toBeNull()
    expect(screen.getByText('KEV on your assets')).toBeInTheDocument()
    expect(screen.getByText('4')).toBeInTheDocument()
  })

  it('hides a widget the viewer may not read (no lock card on the page)', () => {
    const { container } = render(
      <DashboardView dashboard={{ layout, columns: 2 }} data={data('forbidden')} loading={false} />
    )
    expect(screen.queryByText('Emerging threats affecting you')).toBeNull()
    expect(screen.queryByText(/permission to read this data/)).toBeNull()
    expect(container.querySelector('[data-widget-index="0"]')).toBeNull()
    expect(screen.getByText('KEV on your assets')).toBeInTheDocument()
  })

  it('folds earlier tiles into one notice with Customize instead of a card each', () => {
    const onCustomize = vi.fn()
    const { container } = render(
      <DashboardView
        dashboard={{ layout, columns: 2 }}
        data={data('legacy_tile')}
        loading={false}
        onCustomize={onCustomize}
      />
    )
    expect(screen.queryByText('Emerging threats affecting you')).toBeNull()
    expect(container.querySelector('[data-widget-index="0"]')).toBeNull()
    expect(screen.getByTestId('dashboard-legacy-tiles')).toHaveTextContent(
      /tile from the earlier dashboard is not available/
    )
    fireEvent.click(screen.getByRole('button', { name: 'Customize' }))
    expect(onCustomize).toHaveBeenCalledTimes(1)
  })

  it('offers no Customize to a viewer who may not edit', () => {
    render(
      <DashboardView
        dashboard={{ layout, columns: 2 }}
        data={data('legacy_tile')}
        loading={false}
      />
    )
    expect(screen.getByTestId('dashboard-legacy-tiles')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Customize' })).toBeNull()
  })

  it('still shows a widget that is unsupported for another reason', () => {
    render(
      <DashboardView
        dashboard={{ layout, columns: 2 }}
        data={data('facts_building')}
        loading={false}
      />
    )
    expect(screen.getByText('Emerging threats affecting you')).toBeInTheDocument()
  })

  it('says so when every widget is hidden, instead of a blank page', () => {
    render(
      <DashboardView
        dashboard={{ layout: [layout[0]], columns: 2 }}
        data={data('forbidden')}
        loading={false}
      />
    )
    expect(screen.getByText(/Nothing on this dashboard is available to you/)).toBeInTheDocument()
  })
})

describe('DashboardView first run', () => {
  const noFindings = (restricted: boolean) =>
    ({
      dashboard_id: 'd',
      scope: 'personal',
      restricted,
      facts_built_at: 'x',
      computed_at: new Date().toISOString(),
      stale: false,
      widgets: [
        {
          id: 'w_a',
          index: 0,
          widget_type: 'metric',
          state: 'not_measured',
          reason: 'no_findings',
        },
      ],
    }) as unknown as DashboardData
  const one = [stat('w_a', 'findings.open')]

  it('tells a person limited to their teams the real reason, not to import', () => {
    render(
      <DashboardView
        dashboard={{ layout: one, columns: 2 }}
        data={noFindings(true)}
        loading={false}
      />
    )
    expect(screen.getByText(/ask an organization administrator to add you/)).toBeInTheDocument()
    expect(screen.queryByText(/Import results/)).toBeNull()
  })

  it('never suggests importing to someone who cannot import', () => {
    render(
      <DashboardView
        dashboard={{ layout: one, columns: 2 }}
        data={noFindings(false)}
        loading={false}
      />
    )
    expect(screen.getByText(/once someone who can import results/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Import results/ })).toBeNull()
  })
})

describe('DashboardView on a phone', () => {
  const many = Array.from({ length: 8 }, (_, i) => stat(`w_${i}`, 'intel.kev_open'))
  const filled = {
    dashboard_id: 'd',
    scope: 'personal',
    restricted: false,
    facts_built_at: 'x',
    computed_at: new Date().toISOString(),
    stale: false,
    widgets: many.map((_, i) => ({
      id: `w_${i}`,
      index: i,
      widget_type: 'metric',
      state: 'ready',
      shape: 'scalar',
      metric: 'intel.kev_open',
      scalar: { value: i },
    })),
  } as unknown as DashboardData

  it('folds the widgets after the first five behind one button that names how many', () => {
    const { container } = render(
      <DashboardView dashboard={{ layout: many, columns: 2 }} data={filled} loading={false} />
    )
    const folded = () =>
      Array.from(container.querySelectorAll('[data-widget-index]')).filter((el) =>
        el.className.includes('max-sm:hidden')
      ).length
    expect(folded()).toBe(3)
    const more = screen.getByRole('button', { name: 'More widgets on this dashboard (3)' })
    expect(more).toHaveAttribute('aria-expanded', 'false')
    // Only on a phone: from 640px every widget shows and the button is hidden.
    expect(more.className).toContain('sm:hidden')
    fireEvent.click(more)
    expect(folded()).toBe(0)
    expect(screen.getByRole('button', { name: 'Show fewer widgets' })).toHaveAttribute(
      'aria-expanded',
      'true'
    )
  })

  it('has no fold button when five widgets or fewer show', () => {
    render(
      <DashboardView
        dashboard={{ layout: many.slice(0, 5), columns: 2 }}
        data={filled}
        loading={false}
      />
    )
    expect(screen.queryByRole('button', { name: /More widgets/ })).toBeNull()
  })
})
