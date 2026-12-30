import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { I18nProvider } from '@/context/i18n-provider'
import { BriefViz, KpiStripViz, LeversViz } from '../story-viz'
import type { BriefResult, KpisResult, LeversResult } from '../types'

const levers: LeversResult = {
  shape: 'levers',
  levers: [
    {
      kind: 'one_fix',
      count: 27,
      assets: 14,
      title: 'Upgrade openssl to 3.0.15',
      effect: { metric: 'exposure.priority_open', before: 31, after: 19, unit: 'count' },
      href: '/remediation/suggestions',
    },
    {
      kind: 'sla_breached',
      count: 10,
      effect: { metric: 'sla.within', before: 60, after: 66.7, unit: 'percent' },
      href: '/findings?priority_class=P0,P1&sla_status=overdue,exceeded&state=open',
    },
    {
      kind: 'blind_spot',
      count: 1,
      effect: { metric: 'coverage.discovery', before: 75, after: 100, unit: 'percent' },
      href: null,
    },
  ],
}

describe('LeversViz', () => {
  it('words each lever with its exact effect and opens its list', () => {
    render(<LeversViz result={levers} />)
    const items = screen.getAllByRole('listitem')
    expect(items).toHaveLength(3)
    expect(items[0]).toHaveTextContent('31 → 19')
    expect(items[0]).toHaveTextContent(
      'Upgrade openssl to 3.0.15 closes 27 findings on 14 assets; P0–P1 open goes from 31 to 19.'
    )
    expect(within(items[0]).getByRole('link')).toHaveAttribute('href', '/remediation/suggestions')
    expect(items[1]).toHaveTextContent('10 P0–P1 findings are past the SLA')
    // Singular, and no link without a list.
    expect(items[2]).toHaveTextContent('1 tracked asset has no successful scan')
    expect(within(items[2]).queryByRole('link')).toBeNull()
  })

  it('never uses an accent stripe or a middle-dot separator', () => {
    const { container } = render(<LeversViz result={levers} />)
    expect(container.innerHTML).not.toMatch(/border-l-|border-s-\d|border-t-\d/)
    expect(container.textContent).not.toContain(' · ')
  })

  it('says so when nothing stands out', () => {
    render(<LeversViz result={{ shape: 'levers', levers: [] }} />)
    expect(screen.getByText(/Nothing stands out/)).toBeInTheDocument()
  })

  it('renders in Vietnamese', () => {
    render(
      <I18nProvider locale="vi">
        <LeversViz result={levers} />
      </I18nProvider>
    )
    expect(screen.getByText('Một bản sửa')).toBeInTheDocument()
    expect(screen.getByText(/đóng 27 phát hiện trên 14 tài sản/)).toBeInTheDocument()
  })
})

const brief: BriefResult = {
  shape: 'brief',
  since: '2026-10-23T00:00:00Z',
  items: [
    {
      kind: 'change',
      variant: 'down',
      chips: [
        { key: 'opened', value: 8, href: null },
        { key: 'fixed', value: 13, href: null },
      ],
    },
    {
      kind: 'sla_due',
      chips: [
        { key: 'due_soon', value: 4, href: '/findings?sla_status=warning&state=open' },
        { key: 'past_sla', value: 10, href: '/findings?sla_status=overdue,exceeded&state=open' },
      ],
    },
  ],
}

describe('BriefViz', () => {
  it('builds each sentence from its figures and links only exact lists', () => {
    render(<BriefViz result={brief} />)
    const items = screen.getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('Open exposure fell this week: 8 found, 13 fixed.')
    expect(within(items[0]).queryByRole('link')).toBeNull()
    expect(items[1]).toHaveTextContent('4 P0–P2 findings reach the SLA soon, and 10 are past it.')
    const links = within(items[1]).getAllByRole('link')
    expect(links.map((a) => a.getAttribute('href'))).toEqual([
      '/findings?sla_status=warning&state=open',
      '/findings?sla_status=overdue,exceeded&state=open',
    ])
    expect(screen.getByText(/no AI involved/)).toBeInTheDocument()
  })

  it('shows the quiet sentence when every sentence was removed', () => {
    render(<BriefViz result={{ shape: 'brief', since: '2026-10-23T00:00:00Z', items: [] }} />)
    expect(screen.getByText('Nothing changed this week that needs attention.')).toBeInTheDocument()
  })
})

const kpis: KpisResult = {
  shape: 'kpis',
  tiles: [
    {
      key: 'priority_open',
      metric: 'exposure.priority_open',
      measured: true,
      value: 31,
      previous: 43,
      unit: 'count',
      polarity: 'down_good',
      href: '/findings?priority_class=P0,P1&state=open',
    },
    {
      key: 'kev_open',
      metric: 'intel.kev_open',
      measured: true,
      value: 9,
      previous: 7,
      unit: 'count',
      polarity: 'down_good',
      href: '/findings?is_in_kev=true&state=open',
    },
    {
      key: 'sla_within',
      metric: 'sla.within',
      measured: true,
      value: 78,
      previous: null,
      unit: 'percent',
      polarity: 'up_good',
      href: '/findings?sla_status=overdue,exceeded&state=open',
    },
    {
      key: 'time_to_fix',
      metric: 'fix.time_to_fix',
      measured: false,
      reason_key: 'dashboards.reason.too_few_fixed',
      value: null,
      previous: null,
      unit: 'hours',
      polarity: 'down_good',
      href: null,
    },
    {
      key: 'coverage',
      metric: 'coverage.discovery',
      measured: true,
      value: 91,
      previous: null,
      unit: 'percent',
      polarity: 'up_good',
      href: '/assets?coverage=uncovered&program_assets=exclude',
    },
  ],
}

const withParts: KpisResult = {
  shape: 'kpis',
  tiles: kpis.tiles.map((t) => {
    if (t.key === 'priority_open')
      return {
        ...t,
        parts: [
          { key: 'P0', value: 10, href: '/findings?priority_class=P0&state=open' },
          { key: 'P1', value: 21, href: '/findings?priority_class=P1&state=open' },
        ],
      }
    if (t.key === 'sla_within')
      return {
        ...t,
        parts: [{ key: 'breached', value: 40, href: '/findings?sla_status=breached&state=open' }],
      }
    if (t.key === 'coverage')
      return { ...t, parts: [{ key: 'uncovered', value: 50, href: '/assets?coverage=uncovered' }] }
    return t
  }),
}

const slot = (c: HTMLElement, name: string) =>
  Array.from(c.querySelectorAll<HTMLElement>(`[data-slot="${name}"]`))

describe('KpiStripViz', () => {
  it('leads with the figure that has a split, drawn as one bar and two links', () => {
    const { container } = render(<KpiStripViz result={withParts} />)
    const [lead] = slot(container, 'key-lead')
    expect(lead).toHaveTextContent('P0–P1 open')
    expect(lead).toHaveTextContent('31')
    expect(lead).toHaveTextContent('\u221212')
    const segments = slot(lead, 'split-segment')
    expect(segments.map((s) => s.style.flexGrow)).toEqual(['10', '21'])
    expect(within(lead).getByRole('link', { name: /P0 10/ })).toHaveAttribute(
      'href',
      '/findings?priority_class=P0&state=open'
    )
    expect(within(lead).getByRole('link', { name: /P1 21/ })).toHaveAttribute(
      'href',
      '/findings?priority_class=P1&state=open'
    )
    expect(within(lead).getByRole('link', { name: /P0–P1 open/ })).toHaveAttribute(
      'href',
      '/findings?priority_class=P0,P1&state=open'
    )
  })

  it('draws no segment for an empty part', () => {
    const result: KpisResult = {
      shape: 'kpis',
      tiles: [
        {
          ...withParts.tiles[0],
          parts: [
            { key: 'P0', value: 0, href: null },
            { key: 'P1', value: 31, href: null },
          ],
        },
      ],
    }
    const { container } = render(<KpiStripViz result={result} />)
    expect(slot(container, 'split-segment')).toHaveLength(1)
    expect(container).toHaveTextContent('P0 0')
  })

  it('puts past SLA first, mirrored and red while something is overdue', () => {
    const { container } = render(<KpiStripViz result={withParts} />)
    const frames = slot(container, 'key-figure')
    expect(frames).toHaveLength(4)
    expect(frames[0]).toHaveTextContent('Past SLA')
    expect(frames[0]).toHaveTextContent('40')
    expect(frames[0]).toHaveTextContent('78% still within SLA')
    expect(frames[0]).toHaveAttribute('href', '/findings?sla_status=breached&state=open')
    expect(frames[0].className).toContain('before:border-destructive')
    expect(frames[1]).toHaveTextContent('Known exploited')
    expect(frames[1].className).toContain('before:border-border-strong')
    expect(frames[1]).toHaveAttribute('href', '/findings?is_in_kev=true&state=open')
    expect(frames[3]).toHaveTextContent('50 not scanned in 30 days')
  })

  it('keeps the usual frame and ink when nothing is overdue', () => {
    const result: KpisResult = {
      shape: 'kpis',
      tiles: [
        { ...withParts.tiles[2], value: 100, parts: [{ key: 'breached', value: 0, href: null }] },
      ],
    }
    const { container } = render(<KpiStripViz result={result} />)
    const [frame] = slot(container, 'key-figure')
    expect(frame.className).not.toContain('destructive')
    expect(frame.innerHTML).not.toContain('text-destructive')
  })

  it('frames every figure equally when none has a split', () => {
    const { container } = render(<KpiStripViz result={kpis} />)
    expect(slot(container, 'key-lead')).toHaveLength(0)
    const frames = slot(container, 'key-figure')
    expect(frames).toHaveLength(5)
    // A snapshot without the breached count keeps the share within SLA.
    const sla = frames.find((f) => f.textContent?.includes('Within SLA'))
    expect(sla).toHaveTextContent('78%')
    // Not measured: no number, no link.
    const none = frames.find((f) => f.textContent?.includes('Time to fix'))!
    expect(none).toHaveTextContent('Not measured')
    expect(none.tagName).not.toBe('A')
    expect(none).toHaveAttribute('data-state', 'not-measured')
  })

  it('says nothing about change without a previous value', () => {
    const result: KpisResult = {
      shape: 'kpis',
      tiles: [{ ...kpis.tiles[1], previous: null }],
    }
    const { container } = render(<KpiStripViz result={result} />)
    expect(slot(container, 'delta')).toHaveLength(0)
  })

  it.each([1, 2, 3, 4, 5, 6])('holds %i figures', (n) => {
    const result: KpisResult = {
      shape: 'kpis',
      tiles: Array.from({ length: n }, (_, i) => ({ ...kpis.tiles[1], key: `custom_${i}` })),
    }
    const { container } = render(<KpiStripViz result={result} />)
    expect(slot(container, 'key-figure')).toHaveLength(n)
    expect(slot(container, 'key-lead')).toHaveLength(0)
  })
})
