import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { MetricStrip, phoneSpan, smColumns } from '../metric-strip'

describe('MetricStrip embedded', () => {
  const items = [
    { key: 'a', label: 'A', value: 1 },
    { key: 'b', label: 'B', value: 2 },
  ]
  it('draws no border or fill of its own and bleeds into the frame padding', () => {
    const { container } = render(<MetricStrip items={items} embedded />)
    const strip = container.querySelector('[data-slot="metric-strip"]') as HTMLElement
    expect(strip.className).not.toMatch(/(^|\s)border(\s|$)/)
    expect(strip.className).not.toContain('bg-card')
    expect(strip.className).toContain('-mx-3')
    expect(strip.className).toContain('sm:-mx-4')
    const tile = container.querySelector('[data-slot="metric-tile"]') as HTMLElement
    expect(tile.className).toContain('py-1.5')
  })
  it('the standalone strip keeps its border, fill and cell height', () => {
    const { container } = render(<MetricStrip items={items} />)
    const strip = container.querySelector('[data-slot="metric-strip"]') as HTMLElement
    expect(strip.className).toContain('border')
    expect(strip.className).toContain('bg-card')
    expect(strip.className).not.toContain('-mx-3')
    expect(
      (container.querySelector('[data-slot="metric-tile"]') as HTMLElement).className
    ).toContain('py-2.5')
  })
})

describe('MetricStrip', () => {
  it('renders each label and a locale-formatted value', () => {
    render(
      <MetricStrip
        items={[
          { key: 'total', label: 'All findings', value: 12773 },
          { key: 'ratio', label: 'SLA', value: '98%' },
        ]}
      />
    )
    expect(screen.getByText('All findings')).toBeInTheDocument()
    expect(screen.getByText((12773).toLocaleString())).toBeInTheDocument()
    expect(screen.getByText('98%')).toBeInTheDocument()
  })

  it('shows a count that stopped as "10,000+", in the colour of its tone', () => {
    render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Critical risk', value: 10_000, capped: true, tone: 'danger' },
          { key: 'b', label: 'With open findings', value: 10_000, capped: false },
        ]}
      />
    )
    expect(screen.getByText('10,000+')).toHaveClass('text-destructive')
    expect(screen.getByText('10,000')).toBeInTheDocument()
  })

  it('colours a danger metric only while it is positive — a zero stays neutral', () => {
    render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Overdue', value: 3, tone: 'danger' },
          { key: 'b', label: 'In KEV', value: 0, tone: 'danger' },
        ]}
      />
    )
    expect(screen.getByText('3')).toHaveClass('text-destructive')
    expect(screen.getByText('0')).not.toHaveClass('text-destructive')
  })

  it('makes clickable metrics toggle buttons that report their pressed state', () => {
    const onClick = vi.fn()
    render(
      <MetricStrip
        items={[
          { key: 'crit', label: 'Critical', value: 22, onClick, active: true },
          { key: 'total', label: 'Total', value: 93 },
        ]}
      />
    )
    const btn = screen.getByRole('button', { name: /critical/i })
    expect(btn).toHaveAttribute('aria-pressed', 'true')
    fireEvent.click(btn)
    expect(onClick).toHaveBeenCalledTimes(1)
    // Non-clickable metrics are not buttons.
    expect(screen.queryByRole('button', { name: /total/i })).not.toBeInTheDocument()
  })

  it('never fills the default tile at rest: pressed, but no highlight with no meaning', () => {
    const items = (filtered: boolean) => [
      {
        key: 'all',
        label: 'Repositories',
        value: 2,
        onClick: vi.fn(),
        active: !filtered,
        isDefault: true,
      },
      { key: 'failing', label: 'Failing', value: 0, onClick: vi.fn(), active: filtered },
    ]
    const { rerender } = render(<MetricStrip items={items(false)} />)
    const all = screen.getByRole('button', { name: /repositories/i })
    expect(all).toHaveAttribute('aria-pressed', 'true')
    expect(all.classList.contains('bg-accent')).toBe(false)
    // A tile that narrows the list is filled while it applies.
    rerender(<MetricStrip items={items(true)} />)
    const failing = screen.getByRole('button', { name: /failing/i })
    expect(failing).toHaveAttribute('aria-pressed', 'true')
    expect(failing.classList.contains('bg-accent')).toBe(true)
    expect(
      screen.getByRole('button', { name: /repositories/i }).classList.contains('bg-accent')
    ).toBe(false)
  })

  it('balances the tablet grid so no metric is left alone on a row', () => {
    const cols = [1, 2, 3, 4, 5, 6, 7, 8].map(smColumns)
    expect(cols).toEqual([1, 2, 3, 4, 3, 3, 4, 4])
    for (let n = 2; n <= 8; n++) expect(n % smColumns(n)).not.toBe(1)
  })

  it('fills every phone row in at most two rows, never a lone tile', () => {
    const rows = (n: number) => Array.from({ length: n }, (_, i) => phoneSpan(n, i))
    expect(rows(1)).toEqual([6])
    expect(rows(2)).toEqual([3, 3])
    expect(rows(3)).toEqual([2, 2, 2])
    expect(rows(4)).toEqual([3, 3, 3, 3])
    expect(rows(5)).toEqual([2, 2, 2, 3, 3])
    for (let n = 1; n <= 5; n++) {
      const total = rows(n).reduce((a, b) => a + b, 0)
      expect(total % 6, `${n} tiles fill whole rows`).toBe(0)
      expect(total / 6, `${n} tiles take at most two rows`).toBeLessThanOrEqual(2)
    }
  })

  it('never puts a detailed strip in thirds on a phone: halves, the first tile full when odd', () => {
    const rows = (n: number) => Array.from({ length: n }, (_, i) => phoneSpan(n, i, true))
    expect(rows(1)).toEqual([6])
    expect(rows(2)).toEqual([3, 3])
    expect(rows(3)).toEqual([6, 3, 3])
    expect(rows(4)).toEqual([3, 3, 3, 3])
    expect(rows(5)).toEqual([6, 3, 3, 3, 3])
    for (let n = 1; n <= 5; n++) {
      expect(rows(n).reduce((a, b) => a + b, 0) % 6, `${n} tiles fill whole rows`).toBe(0)
    }
  })

  it('lays a strip with detail lines out in halves and keeps its captions on a phone', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Fleet health', value: 0, hint: 'of 1 can take jobs', detail: 'x' },
          {
            key: 'b',
            label: 'Needs attention',
            value: 1,
            detail: 'storage full',
            onClick: vi.fn(),
          },
          { key: 'c', label: 'Updates', value: 0, detail: 'all on the latest', onClick: vi.fn() },
        ]}
      />
    )
    const tiles = Array.from(container.querySelectorAll('[data-slot="metric-tile"]'))
    expect(tiles.map((t) => t.className.match(/(?:^| )(col-span-\d)/)?.[1])).toEqual([
      'col-span-6',
      'col-span-3',
      'col-span-3',
    ])
    expect(screen.getByText('of 1 can take jobs')).not.toHaveClass('hidden')
  })

  it('starts every tile at the top, a toggle button too', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Total', value: 3 },
          { key: 'b', label: 'Open', value: 1, onClick: vi.fn() },
        ]}
      />
    )
    for (const tile of Array.from(container.querySelectorAll('[data-slot="metric-tile"]'))) {
      expect(tile).toHaveClass('flex', 'flex-col', 'justify-start')
    }
  })

  it('keeps a compact strip without captions in thirds with two label lines', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Zones', value: 0 },
          { key: 'b', label: 'Inventory addresses', value: 0 },
          { key: 'c', label: 'Inside a zone', value: 0 },
        ]}
      />
    )
    const tiles = Array.from(container.querySelectorAll('[data-slot="metric-tile"]'))
    for (const tile of tiles) {
      expect(tile).toHaveClass('col-span-2')
      expect(tile.querySelector('[data-slot="metric-label"]')).toHaveClass('min-h-8')
    }
  })

  it('shows a caption on a phone too, in halves: never only a tooltip', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'score', label: 'Security score', value: 46, hint: '/ 100' },
          { key: 'risk', label: 'Checks at risk', value: 2 },
          { key: 'warn', label: 'Checks with a warning', value: 1 },
          { key: 'pass', label: 'Checks passed', value: 6 },
        ]}
      />
    )
    const caption = screen.getByText('/ 100')
    expect(caption.className).not.toMatch(/(?:^| )hidden(?: |$)/)
    const tiles = Array.from(container.querySelectorAll('[data-slot="metric-tile"]'))
    expect(tiles.map((t) => t.className.match(/(?:^| )(col-span-\d)/)?.[1])).toEqual([
      'col-span-3',
      'col-span-3',
      'col-span-3',
      'col-span-3',
    ])
    expect(
      container.querySelector('[data-slot="metric-strip"]')!.getAttribute('data-detailed')
    ).toBe('true')
  })

  it('gives a three-tile strip with a caption halves, the first tile full', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Zones', value: 0, hint: 'covered' },
          { key: 'b', label: 'Inventory addresses', value: 0 },
          { key: 'c', label: 'Inside a zone', value: 0 },
        ]}
      />
    )
    const tiles = Array.from(container.querySelectorAll('[data-slot="metric-tile"]'))
    expect(tiles.map((t) => t.className.match(/(?:^| )(col-span-\d)/)?.[1])).toEqual([
      'col-span-6',
      'col-span-3',
      'col-span-3',
    ])
    expect(screen.getByText('covered').className).not.toMatch(/(?:^| )hidden(?: |$)/)
  })

  it('shows skeletons instead of values while loading', () => {
    render(<MetricStrip loading items={[{ key: 't', label: 'Total', value: 93 }]} />)
    expect(screen.getByText('Total')).toBeInTheDocument()
    expect(screen.queryByText('93')).not.toBeInTheDocument()
  })

  it('keeps the tile height while loading: value line and detail line hold their place', () => {
    const { container } = render(
      <MetricStrip
        loading
        items={[
          { key: 't', label: 'Total', value: 93, detail: '4 new this week' },
          { key: 'u', label: 'Other', value: 2 },
        ]}
      />
    )
    const values = container.querySelectorAll('[data-slot="metric-value"] > span')
    // The skeleton sits in a box of the value's line height (28px, 32px from sm).
    expect(values[0]).toHaveClass('h-7', 'sm:h-8')
    // A tile with a detail reserves its line; one without reserves nothing.
    const details = container.querySelectorAll('[data-slot="metric-detail"]')
    expect(details).toHaveLength(1)
    expect(details[0]).toHaveClass('h-4')
    expect(screen.queryByText('4 new this week')).not.toBeInTheDocument()
  })

  it('holds a taller detail with its own loading shape, then shows the detail', () => {
    const item = {
      key: 't',
      label: 'Total',
      value: 93,
      detail: <span data-testid="bar">bar and legend</span>,
      detailLoading: <span data-testid="bar-skeleton" />,
    }
    const { container, rerender } = render(<MetricStrip loading items={[item]} />)
    const detail = container.querySelector('[data-slot="metric-detail"]')
    // The page's placeholder, not the one-line skeleton.
    expect(detail).not.toHaveClass('h-4')
    expect(detail).toHaveAttribute('aria-hidden')
    expect(screen.getByTestId('bar-skeleton')).toBeInTheDocument()
    expect(screen.queryByTestId('bar')).not.toBeInTheDocument()
    rerender(<MetricStrip items={[item]} />)
    expect(screen.getByTestId('bar')).toBeInTheDocument()
    expect(screen.queryByTestId('bar-skeleton')).not.toBeInTheDocument()
  })
})

describe('MetricStrip warning tone and detail', () => {
  it('colours a warning metric only while positive, and shows its detail', () => {
    render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Needs attention', value: 3, tone: 'warning', detail: 'backlog, key' },
          { key: 'b', label: 'Updates', value: 0, tone: 'warning' },
        ]}
      />
    )
    expect(screen.getByText('3')).toHaveClass('text-warning')
    expect(screen.getByText('0')).not.toHaveClass('text-warning')
    expect(screen.getByText('backlog, key')).toBeInTheDocument()
  })
})

describe('MetricStrip delta and spark', () => {
  const base = { key: 'a', label: 'Open', value: 41, href: '/findings' }
  it('shows the shared delta and sparkline under the value, the tile staying a link', () => {
    const { container } = render(
      <MetricStrip
        items={[
          {
            ...base,
            delta: {
              value: -3,
              text: '-3',
              tone: 'better',
              against: 'vs last week',
              verdict: 'better',
            },
            spark: { values: [50, 47, 44, 41], summary: 'Open fell from 50 to 41' },
          },
          { key: 'b', label: 'Closed', value: 2 },
        ]}
      />
    )
    expect(screen.getByRole('link')).toHaveAttribute('href', '/findings')
    const delta = container.querySelector('[data-slot="delta"]')!
    expect(delta.getAttribute('data-tone')).toBe('better')
    expect(delta.textContent).toContain('vs last week')
    expect(screen.getByRole('img', { name: 'Open fell from 50 to 41' })).toBeInTheDocument()
    // A delta is detail: the strip uses halves on a phone, never a squeezed third.
    expect(
      container.querySelector('[data-slot="metric-strip"]')!.getAttribute('data-detailed')
    ).toBe('true')
  })
  it('hides them while loading and on error so the tile keeps its shape', () => {
    const item = {
      ...base,
      delta: { value: 1, text: '+1', tone: 'worse' as const },
      spark: { values: [1, 2], summary: 's' },
    }
    const { container, rerender } = render(<MetricStrip items={[item]} loading />)
    expect(container.querySelector('[data-slot="delta"]')).toBeNull()
    expect(screen.queryByRole('img')).toBeNull()
    rerender(<MetricStrip items={[item]} error="boom" />)
    expect(container.querySelector('[data-slot="delta"]')).toBeNull()
    expect(screen.queryByRole('img')).toBeNull()
  })
})

describe('MetricStrip over a list', () => {
  const zeros = [
    { key: 'a', label: 'Crown jewels', value: 0 },
    { key: 'b', label: 'Internet-exposed', value: 0 },
  ]
  it('is not drawn when every tile counts zero (the empty state says it)', () => {
    const { container } = render(<MetricStrip items={zeros} listFirst />)
    expect(container.querySelector('[data-slot="metric-strip"]')).toBeNull()
  })
  it('keeps an all-zero strip whose tile is the filter in use (the way back)', () => {
    const { container } = render(
      <MetricStrip items={[{ ...zeros[0], active: true, onClick: () => {} }, zeros[1]]} listFirst />
    )
    expect(container.querySelector('[data-slot="metric-strip"]')).not.toBeNull()
  })
  it('keeps zeros away from a list (a dashboard strip of zeros stays)', () => {
    const { container } = render(<MetricStrip items={zeros} />)
    expect(container.querySelector('[data-slot="metric-strip"]')).not.toBeNull()
  })
  it('keeps its place while loading', () => {
    const { container } = render(<MetricStrip items={zeros} listFirst loading />)
    expect(container.querySelector('[data-slot="metric-strip"]')).not.toBeNull()
  })
  it('is not drawn over an empty list, whatever it counts elsewhere', () => {
    const { container } = render(
      <MetricStrip items={[{ key: 'f', label: 'Frameworks', value: 8 }]} listFirst listEmpty />
    )
    expect(container.querySelector('[data-slot="metric-strip"]')).toBeNull()
  })
  it('a long label wraps on two lines and never puts the strip in phone thirds', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Hành động quản trị bị từ chối (24 giờ)', value: 1 },
          { key: 'b', label: 'B', value: 2 },
          { key: 'c', label: 'C', value: 3 },
        ]}
      />
    )
    const tiles = container.querySelectorAll('[data-slot="metric-tile"]')
    expect(tiles[0].className).toContain('col-span-6')
    const label = container.querySelector('[data-slot="metric-label"]') as HTMLElement
    expect(label.className).not.toContain('sm:truncate')
    expect(label.className).toContain('min-h-8')
  })
  it('never cuts a label by an ellipsis or a line clamp, at any width', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'Mất kết nối, SDK, heartbeat cũ', value: 4 },
          { key: 'b', label: 'Online', value: 2 },
        ]}
      />
    )
    for (const label of Array.from(container.querySelectorAll('[data-slot="metric-label"]'))) {
      expect(label.className).not.toMatch(/truncate|line-clamp|text-ellipsis/)
      expect(label.className).toContain('break-words')
    }
  })
})

describe('MetricStrip on a wide screen', () => {
  it('spans its column, so it ends where the list under it ends (no tile cap)', () => {
    const { container } = render(
      <MetricStrip
        items={[
          { key: 'a', label: 'A', value: 1 },
          { key: 'b', label: 'B', value: 2 },
        ]}
      />
    )
    const strip = container.querySelector('[data-slot="metric-strip"]') as HTMLElement
    expect(strip.className).not.toMatch(/max-w-/)
    expect(strip.style.getPropertyValue('--metric-cols')).toBe('2')
  })
})
