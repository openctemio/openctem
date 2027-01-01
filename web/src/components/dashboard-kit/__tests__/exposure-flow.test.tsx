import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ExposureFlowViz } from '../exposure-flow-viz'
import { ringEdgeInset, ringSegments, type RingPart } from '../flow-rings'
import { IntakeViz } from '../intake-viz'
import type { FlowResult, IntakeData, IntakeSourceRow } from '../types'

// The tooltip popper measures itself; without this it throws when a click opens a tooltip.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const since = new Date(Date.now() - 30 * 86_400_000).toISOString()

function source(
  p: Partial<IntakeSourceRow> & Pick<IntakeSourceRow, 'id' | 'tool' | 'origin'>
): IntakeSourceRow {
  return {
    receipts: 3,
    received: 100,
    created: 20,
    still_detected: 70,
    reopened: 2,
    closed: 1,
    suppressed: 4,
    not_stored: 3,
    last_at: new Date().toISOString(),
    last_status: 'completed',
    health: 'ok',
    expected_every_seconds: 3600,
    drill: `/findings/imports?origin=${p.origin}&tool=${p.tool}`,
    ...p,
  }
}

const intake: IntakeData = {
  since,
  days: 30,
  sources: [
    source({ id: 'sensor:nuclei', tool: 'nuclei', origin: 'sensor', received: 402 }),
    source({
      id: 'connector:cloud',
      tool: 'cloud',
      origin: 'connector',
      received: 173,
      health: 'stale',
      last_at: new Date(Date.now() - 3 * 86_400_000).toISOString(),
    }),
    source({
      id: 'ci:unknown',
      tool: 'unknown',
      origin: 'ci',
      received: 27,
      health: 'failed',
      last_status: 'failed',
    }),
  ],
  totals: source({
    id: ':',
    tool: '',
    origin: '',
    received: 602,
    receipts: 9,
    still_detected: 924,
    created: 300,
    reopened: 12,
    suppressed: 8,
    not_stored: 12,
  }),
  noise: { received: 602, new: 312, merged: 270, suppressed: 8, not_stored: 12 },
  failing: 1,
  stale: 1,
  drill: '/findings/imports?since=x',
  false_positive: { value: 97, drill: '/findings?status=false_positive' },
}

const CORNERS = [
  'rounded-md',
  'before:rounded-tl-md',
  'after:rounded-br-md',
  'before:border-l-[3px]',
  'before:border-t-[3px]',
  'before:border-border-strong',
  'after:border-r-[3px]',
  'after:border-b-[3px]',
  'after:border-border-strong',
]

const flow: FlowResult = {
  shape: 'flow',
  since,
  days: 30,
  intake,
  actionable: { value: 791, drill: '/findings?state=open&priority_class=P0,P1,P2,P3' },
  classes: [
    { key: 'P0', value: 9, drill: '/findings?state=open&priority_class=P0' },
    { key: 'P1', value: 82, drill: '/findings?state=open&priority_class=P1' },
    { key: 'P2', value: 260, drill: '/findings?state=open&priority_class=P2' },
    { key: 'P3', value: 440, drill: '/findings?state=open&priority_class=P3' },
  ],
  open: { value: 791, drill: '/findings?state=open' },
  severity: [
    { key: 'critical', value: 41, drill: '/findings?state=open&severity=critical' },
    { key: 'high', value: 150, drill: '/findings?state=open&severity=high' },
  ],
  past_sla: { value: 43, drill: '/findings?state=open&sla_status=overdue' },
  in_progress: { value: 112, drill: '/findings?status=in_progress' },
  fixed: { value: 318, drill: '/findings?status=resolved' },
  accepted: { value: 22, drill: '/findings?status=accepted' },
  false_positive: { value: 97, drill: '/findings?status=false_positive' },
  stages: {
    shape: 'stages',
    focus: 4,
    stages: [
      {
        key: 'scoping',
        label: 'Scoping',
        value: 12,
        state: 'good',
        drill: '/assets?is_crown_jewel=true',
      },
      {
        key: 'discovery',
        label: 'Discovery',
        value: 91,
        unit: 'percent',
        state: 'warn',
        drill: '/assets?coverage=uncovered',
      },
      {
        key: 'prioritize',
        label: 'Prioritize',
        value: 9,
        state: 'good',
        drill: '/findings?state=open&priority_class=P0',
      },
      { key: 'validate', label: 'Validate', value: null, unit: 'percent', state: 'unmeasured' },
      {
        key: 'mobilize',
        label: 'Mobilize',
        value: 78,
        unit: 'percent',
        state: 'crit',
        drill: '/findings?state=open&sla_status=overdue',
      },
    ],
  },
}

function hrefOf(name: RegExp | string): string | null {
  return screen.getByRole('link', { name }).getAttribute('href')
}

const part = (key: string, value: number): RingPart => ({ key, value, color: 'red', aria: key })

describe('ringSegments', () => {
  it('draws one segment per part with a value, the largest centred at the bottom', () => {
    const segs = ringSegments(
      flow.classes.map((c) => part(c.key ?? '', c.value)),
      92,
      18
    )
    expect(segs.map((x) => x.key)).toEqual(['P0', 'P1', 'P2', 'P3'])
    // P3 (the largest) is centred on 6 o'clock.
    const p3 = segs[3]
    expect(Math.abs((p3.a0 + p3.a1) / 2 - Math.PI)).toBeLessThan(1e-9)
  })

  it('keeps a visible gap after the round caps and a small part visible', () => {
    const r = 140
    const w = 12
    const segs = ringSegments([part('a', 1000), part('b', 1), part('c', 400)], r, w)
    for (let i = 0; i < segs.length; i++) {
      const next = segs[(i + 1) % segs.length]
      let gap = next.a0 - segs[i].a1
      if (gap < 0) gap += 2 * Math.PI
      // The gap minus both half-caps leaves about four viewBox units.
      expect(gap * r - w).toBeGreaterThan(3.9)
    }
    expect(segs[1].a1 - segs[1].a0).toBeGreaterThan(0.019)
  })

  it('leaves out an empty part, closes a single part, draws nothing without values', () => {
    expect(ringSegments([part('P0', 0), part('P1', 5)], 92, 18).map((x) => x.key)).toEqual(['P1'])
    expect(ringSegments([part('P1', 5)], 92, 18)[0].a1).toBeCloseTo(2 * Math.PI)
    expect(ringSegments([part('P0', 0)], 92, 18)).toEqual([])
  })

  it('puts the wire joints on the outer edge of the outer ring', () => {
    // Three rings: outer radius 140 + half of 12 = 146 of 160.
    expect(ringEdgeInset(3)).toBeCloseTo(14 / 320)
    expect(ringEdgeInset(1)).toBeCloseTo((160 - 139) / 320)
  })
})

/**
 * jsdom has no layout: the visual measures 0 px and takes the phone band.
 * `atWidth` gives every element a width so the wide band renders.
 */
function atWidth(width: number) {
  const spy = vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({
    width,
    height: 400,
    top: 0,
    left: 0,
    right: width,
    bottom: 400,
    x: 0,
    y: 0,
    toJSON: () => ({}),
  } as DOMRect)
  return () => spy.mockRestore()
}

describe('ExposureFlowViz on a phone (narrow band)', () => {
  it('shows every figure as a link to the list it counts', () => {
    render(<ExposureFlowViz result={flow} scope="organization" />)
    expect(screen.getByTestId('exposure-flow')).toHaveAttribute('data-band', 'narrow')
    expect(hrefOf(/^Actionable now 791$/)).toBe(flow.actionable.drill)
    expect(hrefOf('P0: 9 actionable findings')).toBe(flow.classes[0].drill)
    expect(hrefOf('P3: 440 actionable findings')).toBe(flow.classes[3].drill)
    expect(hrefOf(/^602 findings received$/)).toBe(intake.drill)
    expect(hrefOf(/^312 new or reopened$/)).toBe(intake.drill)
    expect(hrefOf(/^924 still detected on import$/)).toBe(intake.drill)
    expect(hrefOf(/^8 removed by rules$/)).toBe(intake.drill)
    expect(hrefOf(/^Open 791$/)).toBe(flow.open.drill)
    expect(hrefOf(/^Past SLA 43$/)).toBe(flow.past_sla.drill)
    expect(hrefOf(/^In progress 112$/)).toBe(flow.in_progress.drill)
    expect(hrefOf(/^Fixed 318$/)).toBe(flow.fixed.drill)
    expect(hrefOf(/^Accepted 22$/)).toBe(flow.accepted.drill)
    expect(hrefOf(/^False positive 97$/)).toBe(flow.false_positive.drill)
    expect(hrefOf(/^nuclei Sensor 402 findings/)).toBe(intake.sources[0].drill)
    expect(hrefOf('Mobilize Off track Act here 78% within SLA')).toBe(
      '/findings?state=open&sla_status=overdue'
    )
    expect(screen.getByText('Organization')).toBeInTheDocument()
  })

  it('puts the answer first: actionable, outcomes, stages, then sources; no ring', () => {
    render(<ExposureFlowViz result={flow} />)
    const order = [...screen.getByTestId('exposure-flow').querySelectorAll('[data-testid]')]
      .map((el) => el.getAttribute('data-testid'))
      .filter((id) =>
        ['flow-headline', 'flow-outcomes', 'flow-stages', 'flow-sources'].includes(id ?? '')
      )
    expect(order).toEqual(['flow-headline', 'flow-outcomes', 'flow-stages', 'flow-sources'])
    expect(screen.getByTestId('flow-priority-bar').querySelectorAll('[data-part]')).toHaveLength(4)
    expect(screen.queryByRole('group', { name: /by priority class/ })).not.toBeInTheDocument()
  })

  it('shows the same rings small beside the headline: decorative, a tap explains', () => {
    render(<ExposureFlowViz result={flow} />)
    const rings = within(screen.getByTestId('flow-headline')).getByTestId('flow-rings')
    expect(rings).toHaveAttribute('aria-hidden', 'true')
    expect(rings.querySelectorAll('[data-ring]')).toHaveLength(3)
    expect(rings.querySelector('[role="link"]')).toBeNull()
    const seg = rings.querySelector('[data-seg="p:P0"]') as Element
    fireEvent.pointerDown(seg, { pointerType: 'touch' })
    fireEvent.click(seg)
    expect(within(screen.getByRole('tooltip')).getByText('Actionable: P0')).toBeInTheDocument()
  })

  it('shows the actionable total once, without the old period caption', () => {
    render(<ExposureFlowViz result={{ ...flow, open: { value: 800, drill: flow.open.drill } }} />)
    expect(screen.getAllByText('791')).toHaveLength(1)
    expect(screen.queryByText(/not part of the period/)).not.toBeInTheDocument()
  })

  it('says how unhealthy sources are in words, not only colour', () => {
    render(<ExposureFlowViz result={flow} />)
    expect(screen.getByText(/Stale, last receipt 3 days ago/)).toBeInTheDocument()
    expect(screen.getByText(/Failed/)).toBeInTheDocument()
    expect(screen.getAllByText('Unnamed tool').length).toBeGreaterThan(0)
  })

  it('opens the source tooltip on hover with its receipts and its split', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={flow} />)
    await user.hover(screen.getByRole('link', { name: /^nuclei Sensor 402 findings/ }))
    const tip = screen.getByRole('tooltip')
    expect(within(tip).getByText('nuclei')).toBeInTheDocument()
    expect(within(tip).getByText('Seen again')).toBeInTheDocument()
    expect(within(tip).getByText('Not stored')).toBeInTheDocument()
    expect(within(tip).getByRole('link', { name: 'View 3 receipts' })).toHaveAttribute(
      'href',
      intake.sources[0].drill
    )
  })

  it('shows why sources are missing for a scoped read, never organization volumes', () => {
    render(
      <ExposureFlowViz
        result={{ ...flow, intake: null, intake_reason_key: 'dashboards.reason.organization_only' }}
        scope="personal"
      />
    )
    expect(screen.queryByRole('link', { name: /^nuclei/ })).not.toBeInTheDocument()
    expect(screen.queryByText(/602/)).not.toBeInTheDocument()
    expect(screen.getByText('Your scope')).toBeInTheDocument()
    expect(hrefOf(/^Actionable now 791$/)).toBe(flow.actionable.drill)
  })

  it('never links an unsafe drill', () => {
    render(<ExposureFlowViz result={{ ...flow, fixed: { value: 3, drill: null } }} />)
    expect(screen.queryByRole('link', { name: /^Fixed 3$/ })).not.toBeInTheDocument()
  })

  it('has a table view with the same figures', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={flow} />)
    await user.click(screen.getByRole('button', { name: 'Show table' }))
    const table = screen.getAllByRole('table')
    expect(table.length).toBeGreaterThanOrEqual(3)
    expect(screen.getByRole('row', { name: /P2 260/ })).toBeInTheDocument()
  })
})

describe('stages: the flag floats, it never adds height', () => {
  const inFlow = (li: Element) =>
    Array.from(li.children).filter(
      (c) => !/\babsolute\b/.test(c.getAttribute('class') ?? '') && !c.hasAttribute('aria-hidden')
    )

  let restore: () => void
  beforeEach(() => {
    // The wide stage row (a card of 660 px or more); the phone band draws a list.
    restore = atWidth(1200)
  })
  afterEach(() => restore())

  it('takes no room in the row: every stage has the same flow children with and without it', () => {
    render(<ExposureFlowViz result={flow} />)
    const items = Array.from(screen.getByTestId('flow-stages').children)
    const withFlag = items.find((li) => li.hasAttribute('aria-current'))!
    const without = items.find((li) => !li.hasAttribute('aria-current'))!
    expect(inFlow(withFlag).map((c) => c.tagName)).toEqual(inFlow(without).map((c) => c.tagName))
    const flag = within(withFlag as HTMLElement).getByTestId('stage-act-here')
    expect(flag.className).toMatch(/\babsolute\b/)
    expect(flag.className).toMatch(/whitespace-nowrap/)
    expect(flag.className).not.toMatch(/max-w-full/)
  })

  it('reads after the figure, and the focused stage sits on a quiet surface', () => {
    render(<ExposureFlowViz result={flow} />)
    const li = screen.getByTestId('flow-stages').querySelector('[aria-current="step"]')!
    const link = li.querySelector('a')!
    const flag = within(li as HTMLElement).getByTestId('stage-act-here')
    expect(link.compareDocumentPosition(flag) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    const surface = li.querySelector('[data-testid="stage-surface"]')!
    expect(surface).toHaveAttribute('aria-hidden', 'true')
    expect(surface.className).toMatch(/rounded/)
    expect(surface.className).not.toMatch(/border-(l|t)-/)
  })

  it.each([
    [0, 900],
    [1, 900],
    [2, 900],
    [3, 900],
    // The last stage flag would run into the outcomes column below 990.
    [4, 990],
  ])(
    'centres the flag on stage %i where the card has room beside the strip (%ipx)',
    (focus, from) => {
      render(<ExposureFlowViz result={{ ...flow, stages: { ...flow.stages!, focus } }} />)
      const flag = within(screen.getByTestId('flow-stages')).getByTestId('stage-act-here')
      expect(flag.className.split(' ')).toEqual(
        expect.arrayContaining([
          `@min-[${from}px]:left-1/2`,
          `@min-[${from}px]:right-auto`,
          `@min-[${from}px]:-translate-x-1/2`,
        ])
      )
      // One label on the surface's own tint, not a white cut in it.
      expect(flag.className.split(' ')).toContain('bg-muted')
      expect(flag.className.split(' ')).not.toContain('bg-card')
    }
  )

  it('keeps room above the row for the flag, and lines it up with the surface edge at both ends of a narrower card', () => {
    for (const [focus, side] of [
      [0, 'left-1'],
      [4, 'right-1'],
    ] as const) {
      const { unmount } = render(
        <ExposureFlowViz result={{ ...flow, stages: { ...flow.stages!, focus } }} />
      )
      const stages = screen.getByTestId('flow-stages')
      expect(stages.className).toMatch(/\bpt-4\b/)
      expect(screen.getByTestId('stage-surface').className).toContain('inset-x-1')
      const flag = within(stages).getByTestId('stage-act-here')
      expect(flag.className.split(' ')).toContain(`@min-[420px]:${side}`)
      unmount()
    }
  })
})

describe('stages: one icon set, state in words, act-here apart', () => {
  it('keeps the focus stage icon in its own state colour and marks "Act here" separately', () => {
    render(<ExposureFlowViz result={flow} />)
    const stages = screen.getByTestId('flow-stages')
    const current = stages.querySelector('[aria-current="step"]') as HTMLElement
    expect(current).toHaveAttribute('data-state', 'crit')
    const icon = current.querySelector('svg[data-state]') as SVGElement
    expect(icon.getAttribute('class')).toContain('text-destructive')
    expect(icon.getAttribute('class')).not.toContain('signal')
    expect(within(current).getByTestId('stage-act-here')).toHaveTextContent('Act here')
    expect(within(current).getByText('Off track')).toBeInTheDocument()
  })

  it('each stage link is named by its visible words first, in order (label in name)', () => {
    render(<ExposureFlowViz result={flow} />)
    const stages = screen.getByTestId('flow-stages')
    for (const link of within(stages).getAllByRole('link')) {
      expect(link).not.toHaveAttribute('aria-label')
      const shown = link.cloneNode(true) as HTMLElement
      shown.querySelectorAll('.sr-only').forEach((el) => el.remove())
      const visible = (shown.textContent ?? '').replace(/\s+/g, ' ').trim()
      expect(visible).not.toBe('')
      expect((link.textContent ?? '').replace(/\s+/g, ' ')).toContain(visible)
    }
  })

  it('names what each figure measures, so a count and a share never read as one unit', () => {
    render(<ExposureFlowViz result={flow} />)
    const stages = screen.getByTestId('flow-stages')
    expect(within(stages).getByText('crown jewels')).toBeInTheDocument()
    expect(within(stages).getByText('scanned')).toBeInTheDocument()
    expect(within(stages).getByText('open P0')).toBeInTheDocument()
    expect(within(stages).getByText('within SLA')).toBeInTheDocument()
    expect(within(stages).getByText('Not measured')).toBeInTheDocument()
  })
})

describe('sources: ranked bars by findings or assets, by tool or instance', () => {
  const now = new Date().toISOString()
  const withAssets: FlowResult = {
    ...flow,
    intake: {
      ...intake,
      sources: [
        source({
          id: 'sensor:nuclei',
          tool: 'nuclei',
          origin: 'sensor',
          received: 402,
          kind: 'detection',
          instances: [
            {
              id: 's1',
              kind: 'sensor',
              name: 'edge-01',
              received: 402,
              health: 'ok',
              last_at: now,
              sensor_href: '/sensors/s1',
            },
          ],
        }),
        source({
          id: 'sensor:subfinder',
          tool: 'subfinder',
          origin: 'sensor',
          received: 0,
          assets: 9000,
          kind: 'discovery',
          instances: [
            {
              id: 's1',
              kind: 'sensor',
              name: 'edge-01',
              received: 0,
              assets: 6000,
              health: 'ok',
              last_at: now,
              sensor_href: '/sensors/s1',
            },
            {
              id: 's2',
              kind: 'sensor',
              name: 'dc-02',
              received: 0,
              assets: 3000,
              health: 'failed',
              last_at: now,
              sensor_href: '/sensors/s2',
            },
          ],
        }),
        source({ id: 'sensor:dnsx', tool: 'dnsx', origin: 'sensor', received: 0, assets: 0 }),
        source({
          id: 'platform:version-match',
          tool: 'version-match',
          origin: 'platform',
          received: 59,
          kind: 'platform',
          instances: [
            {
              id: 'platform',
              kind: 'platform',
              name: 'Platform',
              received: 59,
              health: 'ok',
              last_at: now,
            },
          ],
        }),
      ],
    },
  }
  const ranked = () =>
    [...screen.getByTestId('ranked-bars').querySelectorAll('li[data-key]')].map((li) =>
      li.getAttribute('data-key')
    )

  beforeEach(() => {
    try {
      window.localStorage.clear()
    } catch {
      /* no storage */
    }
  })

  it('ranks by findings first and lists every source, the silent ones last', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={withAssets} />)
    // A discovery tool with assets but no findings says so, it is never a "0" folded away.
    expect(ranked()).toEqual([
      's:sensor:nuclei',
      's:platform:version-match',
      's:sensor:subfinder',
      's:sensor:dnsx',
    ])
    expect(screen.getByRole('link', { name: /^subfinder Sensor 9,000 assets/ })).toBeInTheDocument()
    expect(screen.getByTestId('ranked-zeros')).toHaveTextContent('Hide 1 with nothing')
    await user.click(screen.getByTestId('ranked-zeros'))
    expect(ranked()).toEqual(['s:sensor:nuclei', 's:platform:version-match', 's:sensor:subfinder'])
    expect(screen.getByTestId('ranked-zeros')).toHaveTextContent(
      '+1 source with nothing in 30 days'
    )
    expect(hrefOf(/^version-match Platform 59 findings/)).toBe(withAssets.intake?.sources[3].drill)
  })

  it('re-ranks by assets, so a discovery tool is never shown as zero', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={withAssets} />)
    await user.click(screen.getByRole('button', { name: 'Assets' }))
    expect(ranked()[0]).toBe('s:sensor:subfinder')
    expect(screen.getByRole('link', { name: /^subfinder Sensor 9,000 assets/ })).toBeInTheDocument()
    expect(screen.queryAllByTestId('rank-move')).toHaveLength(0)
  })

  it('groups by instance from the same read, a failing instance keeps its dot', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={withAssets} />)
    await user.click(screen.getByRole('button', { name: 'Source instance' }))
    expect(ranked()).toEqual(['i:sensor:s1', 'i:platform:platform', 'i:sensor:s2'])
    // An instance lists the tools it ran under its name (instance, then tools).
    const failing = screen.getByRole('link', { name: /^dc-02 Sensor 3,000 assets subfinder/ })
    expect(failing).toHaveAttribute('href', '/sensors/s2')
    expect(failing).toHaveAttribute('data-health', 'failed')
  })

  it('lists the instances that fed a tool in its tooltip, with a link to the sensor', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={withAssets} />)
    await user.hover(screen.getByRole('link', { name: /^nuclei Sensor 402 findings/ }))
    const tip = screen.getByRole('tooltip')
    expect(within(tip).getByText('edge-01')).toBeInTheDocument()
    expect(within(tip).getByText('402 (100%)')).toBeInTheDocument()
    expect(within(tip).getByRole('link', { name: 'Per-sensor activity' })).toHaveAttribute(
      'href',
      '/sensors/s1'
    )
  })

  it('remembers the view on this browser and survives blocked storage', async () => {
    const user = userEvent.setup()
    const { unmount } = render(<ExposureFlowViz result={withAssets} />)
    await user.click(screen.getByRole('button', { name: 'Source instance' }))
    unmount()
    render(<ExposureFlowViz result={withAssets} />)
    expect(screen.getByRole('button', { name: 'Source instance' })).toHaveAttribute(
      'aria-pressed',
      'true'
    )
    cleanup()
    const get = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    const set = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    render(<ExposureFlowViz result={withAssets} />)
    await user.click(screen.getByRole('button', { name: 'Assets' }))
    expect(ranked()[0]).toBe('s:sensor:subfinder')
    get.mockRestore()
    set.mockRestore()
  })

  it('hides the switches when no source carries assets or instances', () => {
    render(<ExposureFlowViz result={flow} />)
    expect(screen.queryByRole('group', { name: 'View' })).not.toBeInTheDocument()
  })
})

describe('ExposureFlowViz on a wide card', () => {
  let restore: () => void
  beforeEach(() => {
    restore = atWidth(1200)
  })
  afterEach(() => restore())

  it('keeps the ring, its arcs are links, the funnel has no actionable figure', () => {
    render(<ExposureFlowViz result={flow} />)
    expect(screen.getByTestId('exposure-flow')).toHaveAttribute('data-band', 'wide')
    expect(
      screen.getByRole('link', { name: 'P0: 9 findings, 1.1% of actionable' })
    ).toBeInTheDocument()
    expect(hrefOf(/^Findings received 602$/)).toBe(intake.drill)
    expect(hrefOf(/^New or reopened 312$/)).toBe(intake.drill)
    expect(hrefOf(/^Actionable now 791 by priority class$/)).toBe(flow.actionable.drill)
  })

  it('reads from the outside in: received by source, new by source, actionable by class', () => {
    render(<ExposureFlowViz result={flow} />)
    const rings = screen.getByRole('group', { name: /by source, actionable findings/ })
    expect(rings.querySelectorAll('[data-ring]')).toHaveLength(3)
    expect(rings.querySelectorAll('[data-testid="ring-track"]')).toHaveLength(3)
    expect(
      screen.getByRole('link', { name: 'nuclei: 402 findings received, 67% of received' })
    ).toBeInTheDocument()
    // created 20 + reopened 2 of the 312 new or reopened.
    expect(
      screen.getByRole('link', { name: 'nuclei: 22 new or reopened, 7.1% of new or reopened' })
    ).toBeInTheDocument()
    // The source keeps one colour on its row and both arcs.
    const row = screen.getByRole('link', { name: /^nuclei Sensor 402 findings/ })
    const bar = row.querySelector('[data-testid="ranked-bar"]') as HTMLElement
    const outer = rings.querySelector('[data-seg="s:sensor:nuclei"]')
    const middle = rings.querySelector('[data-seg="n:sensor:nuclei"]')
    expect(bar.style.background).toBe('var(--viz-cat-1)')
    expect(outer?.getAttribute('stroke')).toBe('var(--viz-cat-1)')
    expect(middle?.getAttribute('stroke')).toBe('var(--viz-cat-1)')
  })

  it('lights a source on either arc: its row and both arcs stay, the rest dims', () => {
    render(<ExposureFlowViz result={flow} />)
    const arc = screen.getByRole('link', { name: /^nuclei: 22 new or reopened/ })
    act(() => arc.focus())
    const tip = screen.getByRole('tooltip')
    expect(within(tip).getByText('Share of new or reopened')).toBeInTheDocument()
    expect(within(tip).getByText('7.1%')).toBeInTheDocument()
    expect(within(tip).getByRole('link', { name: 'View 3 receipts' })).toHaveAttribute(
      'href',
      intake.sources[0].drill
    )
    const dimmed = (sel: string) => !!document.querySelector(sel)?.closest('.opacity-30')
    expect(dimmed('[data-seg="s:sensor:nuclei"]')).toBe(false)
    expect(dimmed('[data-seg="n:sensor:nuclei"]')).toBe(false)
    expect(dimmed('[data-seg="s:connector:cloud"]')).toBe(true)
    expect(dimmed('[data-seg="p:P0"]')).toBe(true)
    const row = screen.getByRole('link', { name: /^nuclei Sensor 402 findings/ })
    expect(row.className).not.toContain('opacity-30')
  })

  it('an outer arc lights the middle arc of its source', () => {
    render(<ExposureFlowViz result={flow} />)
    act(() => screen.getByRole('link', { name: /^cloud: 173 findings received/ }).focus())
    const dimmed = (sel: string) => !!document.querySelector(sel)?.closest('.opacity-30')
    expect(dimmed('[data-seg="n:connector:cloud"]')).toBe(false)
    expect(dimmed('[data-seg="n:sensor:nuclei"]')).toBe(true)
    expect(within(screen.getByRole('tooltip')).getByText('Share of received')).toBeInTheDocument()
  })

  it('a focused source keeps its colour on its wire, the only wire that glows', () => {
    render(<ExposureFlowViz result={flow} />)
    act(() => screen.getByRole('link', { name: /^nuclei Sensor 402 findings/ }).focus())
    const wire = (k: string) =>
      document.querySelector(`[data-wire-key="w:s:${k}"] path`) as SVGPathElement
    const bar = screen
      .getByRole('link', { name: /^nuclei Sensor 402 findings/ })
      .querySelector('[data-testid="ranked-bar"]') as HTMLElement
    const arc = document.querySelector('[data-seg="s:sensor:nuclei"]')
    // One source, one colour: bar, arc and wire.
    expect(wire('sensor:nuclei').getAttribute('stroke')).toBe(bar.style.background)
    expect(wire('sensor:nuclei').getAttribute('stroke')).toBe(arc?.getAttribute('stroke'))
    expect(wire('sensor:nuclei').style.filter).toContain('drop-shadow')
    expect(wire('connector:cloud').getAttribute('stroke')).not.toBe('var(--viz-cat-1)')
    expect(wire('connector:cloud').style.filter).toBe('')
    expect(document.querySelectorAll('[data-wire-key] path[style*="drop-shadow"]')).toHaveLength(1)
  })

  it('draws a wire proportional to its volume, 1 to 6 px', async () => {
    const { wireWidth } = await import('../flow-parts')
    expect(wireWidth(100, 100)).toBe(6)
    expect(wireWidth(50, 100)).toBe(3.5)
    expect(wireWidth(0, 100)).toBe(1)
  })

  it('shows each outcome as a box, its label above its figure', () => {
    render(<ExposureFlowViz result={flow} />)
    const open = within(screen.getByTestId('flow-outcomes')).getByRole('link', {
      name: /^Open 791/,
    })
    const [label, figure] = [...open.children] as HTMLElement[]
    expect(label).toHaveTextContent('Open')
    expect(figure).toHaveTextContent('791')
  })

  it('never cuts an outcome label: it wraps, and the figures of the row stay on one line', () => {
    const restore = atWidth(390)
    render(<ExposureFlowViz result={flow} />)
    for (const tile of within(screen.getByTestId('flow-outcomes')).getAllByRole('link')) {
      expect(tile.firstElementChild).not.toHaveClass('truncate')
      expect(tile).toHaveClass('content-between')
    }
    restore()
  })

  it.each([
    ['a phone', 390],
    ['a wide card', 1200],
  ])('frames each figure beside the ring with the logo corners on %s', (_, width) => {
    const restore = atWidth(width)
    render(<ExposureFlowViz result={flow} />)
    const rows = [...screen.getByTestId('flow-sources').querySelectorAll('li[data-key] > *')]
    const tiles = within(screen.getByTestId('flow-outcomes')).getAllByRole('link')
    expect(rows).toHaveLength(intake.sources.length)
    expect(tiles).toHaveLength(6)
    const usual = [...rows, ...tiles.filter((el) => !/^Past SLA/.test(el.textContent ?? ''))]
    expect(usual).toHaveLength(intake.sources.length + 5)
    for (const el of usual) {
      // Top-left and bottom-right brackets, both in the strong border colour, shaped as in the app icon.
      expect(el.className.split(' ')).toEqual(expect.arrayContaining(CORNERS))
    }
    restore()
  })

  it('draws the corners around those figures only: no dashed frame, none around the ring', () => {
    const restore = atWidth(1200)
    const { container } = render(<ExposureFlowViz result={flow} />)
    for (const id of ['flow-sources', 'flow-outcomes']) {
      expect(screen.getByTestId(id).className).not.toContain('border-dashed')
    }
    const framed = [...container.querySelectorAll('*')].filter((el) =>
      el.getAttribute('class')?.includes('before:size-[17px]')
    )
    expect(framed).toHaveLength(intake.sources.length + 6)
    const ring = screen.getByRole('group', { name: /by priority class/ })
    expect(framed.some((el) => el.contains(ring) || ring.contains(el))).toBe(false)
    restore()
  })

  const MIRRORED = [
    'before:right-0',
    'before:border-r-[3px]',
    'before:rounded-tr-md',
    'before:border-destructive',
    'after:left-0',
    'after:border-l-[3px]',
    'after:rounded-bl-md',
    'after:border-destructive',
  ]
  const pastSla = (value: number) => {
    render(<ExposureFlowViz result={{ ...flow, past_sla: { ...flow.past_sla, value } }} />)
    const tile = within(screen.getByTestId('flow-outcomes')).getByRole('link', {
      name: /^Past SLA/,
    })
    return tile.className.split(' ')
  }

  it.each([
    ['a phone', 390],
    ['a wide card', 1200],
  ])('mirrors the corners of Past SLA, in red, while something is overdue on %s', (_, width) => {
    const restore = atWidth(width)
    const classes = pastSla(43)
    expect(classes).toEqual(expect.arrayContaining(['rounded-md', ...MIRRORED]))
    expect(classes).not.toContain('before:left-0')
    expect(classes).not.toContain('after:right-0')
    restore()
  })

  it.each([
    ['nothing is overdue', 0],
    ['it could not be counted', null],
  ])('gives Past SLA the usual frame when %s', (_, value) => {
    const restore = atWidth(1200)
    const classes = pastSla(value as number)
    expect(classes).toEqual(expect.arrayContaining(CORNERS))
    for (const c of MIRRORED) expect(classes).not.toContain(c)
    restore()
  })

  it('keeps one left edge and one top for the two columns, and air under the ring figure', () => {
    const restore = atWidth(1200)
    const sources = Array.from({ length: 8 }, (_, i) =>
      source({ id: `sensor:t${i}`, tool: `t${i}`, origin: 'sensor', received: 100 - i })
    )
    render(<ExposureFlowViz result={{ ...flow, intake: { ...intake, sources } }} />)
    const classes = (el: Element) => el.className.split(' ')
    for (const name of [/^Sources/, 'Outcomes']) {
      expect(classes(screen.getByRole('heading', { name }))).toContain('mb-1')
    }
    expect(classes(screen.getByText(/^Closed in /))).not.toContain('px-2.5')
    const toggle = screen.getByRole('button', { name: 'Show all 8' })
    expect(classes(toggle.parentElement!)).toContain('-ms-2')
    const footer = screen.getByRole('link', { name: /still detected on import$/ }).parentElement!
    expect(classes(footer)).not.toContain('px-2')
    expect(classes(screen.getByText('by priority class'))).toContain('mt-1.5')
    restore()
  })

  it('a funnel figure lights its whole ring', () => {
    render(<ExposureFlowViz result={flow} />)
    act(() => screen.getByRole('link', { name: /^Findings received 602$/ }).focus())
    const dimmed = (sel: string) => !!document.querySelector(sel)?.closest('.opacity-30')
    expect(dimmed('[data-seg="s:sensor:nuclei"]')).toBe(false)
    expect(dimmed('[data-seg="s:ci:unknown"]')).toBe(false)
    expect(dimmed('[data-seg="n:sensor:nuclei"]')).toBe(true)
  })

  it('a scoped read draws the actionable ring alone, never organization volumes', () => {
    render(<ExposureFlowViz result={{ ...flow, intake: null }} />)
    const rings = screen.getByRole('group', { name: 'Actionable findings by priority class' })
    expect(rings.querySelectorAll('[data-ring]')).toHaveLength(1)
    expect(rings.querySelector('[data-seg^="s:"]')).toBeNull()
  })

  it('lights a class on focus: centre swaps, the tooltip opens with its list, Escape closes it', () => {
    render(<ExposureFlowViz result={flow} />)
    const arc = screen.getByRole('link', { name: 'P0: 9 findings, 1.1% of actionable' })
    act(() => arc.focus())
    expect(screen.getByTestId('flow-centre')).toHaveTextContent('9')
    const tip = screen.getByRole('tooltip')
    expect(arc).toHaveAttribute('aria-describedby', tip.id)
    expect(within(tip).getByText('Actionable: P0')).toBeInTheDocument()
    expect(within(tip).getByRole('link', { name: 'View 9 findings' })).toHaveAttribute(
      'href',
      flow.classes[0].drill
    )
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()
    expect(screen.getByTestId('flow-centre')).toHaveTextContent('791')
  })
})

describe('IntakeViz', () => {
  it('splits received into parts that sum to it, each opening the receipts', () => {
    render(<IntakeViz result={{ shape: 'intake', intake }} />)
    const n = intake.noise
    // New or reopened is the receipt list's New plus Reopened; suppressed is
    // counted apart from created, so the four parts sum to received.
    expect(n.new + n.merged + n.suppressed + n.not_stored).toBe(n.received)
    expect(n.new).toBe(intake.totals.created + intake.totals.reopened)
    expect(hrefOf('Merged: 270')).toBe(intake.drill)
    expect(hrefOf('Suppressed by rules: 8')).toBe(intake.drill)
    expect(screen.getByText('290 noise removed')).toBeInTheDocument()
    expect(hrefOf('97 findings closed as false positive')).toBe(intake.false_positive.drill)
  })

  it('lists every source with its health and lights its summary on hover', async () => {
    const user = userEvent.setup()
    render(<IntakeViz result={{ shape: 'intake', intake }} />)
    expect(screen.getByText('1 failing')).toBeInTheDocument()
    expect(screen.getByText('1 stale')).toBeInTheDocument()
    expect(hrefOf('602 findings received')).toBe(intake.drill)
    await user.hover(screen.getByRole('link', { name: /^cloud Connector/ }))
    // The summary shows the hovered source.
    expect(screen.getByRole('link', { name: '173 findings received' })).toHaveAttribute(
      'href',
      intake.sources[1].drill
    )
    expect(screen.getByRole('tooltip')).toBeInTheDocument()
  })

  const discovery: IntakeData = {
    ...intake,
    sources: [
      ...intake.sources,
      source({
        id: 'sensor:subfinder',
        tool: 'subfinder',
        origin: 'sensor',
        kind: 'discovery',
        received: 0,
        created: 0,
        reopened: 0,
        assets: 412,
        instances: [
          {
            id: 's1',
            kind: 'sensor',
            name: 'edge-01',
            received: 0,
            assets: 412,
            health: 'ok',
            last_at: null,
            sensor_href: '/sensors/s1',
          },
        ],
      }),
      source({ id: 'sensor:naabu', tool: 'naabu', origin: 'sensor', received: 0, assets: 0 }),
      source({ id: 'sensor:asn', tool: 'asn', origin: 'sensor', received: 0, assets: 0 }),
    ],
  }

  it('keeps each figure beside its name: rows at a fixed width, the curves take the rest', () => {
    const { container } = render(<IntakeViz result={{ shape: 'intake', intake: discovery }} />)
    const grid = container.querySelector('[data-band]') as HTMLElement
    // The rows' column is a fixed 20 rem, the curves' column takes what is left.
    expect(grid.className).toContain('@min-[560px]:grid-cols-[20rem_minmax(2.5rem,1fr)_')
    // The sources and the summary sit on a tint, without a frame.
    expect(screen.getByTestId('intake-sources').className).toContain('@min-[560px]:bg-muted/40')
    expect(screen.getByTestId('intake-summary').className).toContain('bg-muted/40')
    for (const id of ['intake-sources', 'intake-summary']) {
      expect(screen.getByTestId(id).className).not.toContain('border')
    }
  })

  it('shows assets for a discovery tool and folds the sources with nothing', () => {
    render(<IntakeViz result={{ shape: 'intake', intake: discovery }} />)
    expect(screen.getByRole('link', { name: /^subfinder Sensor 412 assets/ })).toHaveAttribute(
      'href',
      discovery.sources[3].drill
    )
    expect(screen.getByTestId('ranked-zeros')).toHaveTextContent(
      '+2 sources with nothing in 30 days'
    )
    expect(screen.queryByRole('link', { name: /^naabu/ })).not.toBeInTheDocument()
    // The per-source table gives discovery tools an Assets column.
    expect(screen.getAllByRole('columnheader', { name: 'Assets' }).length).toBeGreaterThan(0)
  })

  it('orders discovery tools by the assets they found', () => {
    const more: IntakeData = {
      ...discovery,
      sources: [
        ...discovery.sources,
        source({ id: 'sensor:dnsx', tool: 'dnsx', origin: 'sensor', received: 0, assets: 9 }),
      ],
    }
    render(<IntakeViz result={{ shape: 'intake', intake: more }} />)
    const keys = [...document.querySelectorAll('[data-testid="ranked-bars"] li')].map((li) =>
      li.getAttribute('data-key')
    )
    expect(keys.indexOf('s:sensor:subfinder')).toBeLessThan(keys.indexOf('s:sensor:dnsx'))
  })

  it('groups by instance with its tools under its name (instance, then tools)', async () => {
    const user = userEvent.setup()
    render(<IntakeViz result={{ shape: 'intake', intake: discovery }} />)
    await user.click(screen.getByRole('button', { name: 'Source instance' }))
    expect(
      screen.getByRole('link', { name: /^edge-01 Sensor 412 assets subfinder/ })
    ).toHaveAttribute('href', '/sensors/s1')
  })
})

// The seeded organization of the 2026-10-25 screenshots: 1,634 findings
// received, 346 new, 83 of them closed on arrival by a rule, 760 open now.
// Every figure is what the receipt list shows for the same filter, and the
// funnel's flow steps never grow; the stock is set apart.
describe('one definition per figure (count equals the list it opens)', () => {
  const seeded: IntakeData = {
    ...intake,
    sources: [
      source({
        id: 'sensor:a',
        tool: 'a',
        origin: 'sensor',
        received: 1634,
        created: 346,
        reopened: 0,
        suppressed: 83,
      }),
    ],
    totals: source({
      id: ':',
      tool: '',
      origin: '',
      received: 1634,
      created: 346,
      reopened: 0,
      suppressed: 83,
      not_stored: 5,
    }),
    noise: { received: 1634, new: 346, merged: 1200, suppressed: 83, not_stored: 5 },
  }
  const seededFlow: FlowResult = {
    ...flow,
    intake: seeded,
    actionable: { value: 760, drill: flow.actionable.drill },
  }

  it('shows the same new figure in the summary, the headline and the funnel', () => {
    const t = seeded.totals
    expect(seeded.noise.new).toBe(t.created + t.reopened)
    expect(
      seeded.noise.new + seeded.noise.merged + seeded.noise.suppressed + seeded.noise.not_stored
    ).toBe(seeded.noise.received)
    render(<IntakeViz result={{ shape: 'intake', intake: seeded }} />)
    expect(screen.getByText('+346')).toBeInTheDocument()
    expect(hrefOf('New or reopened: 346')).toBe(seeded.drill)
    expect(screen.queryByText('263')).not.toBeInTheDocument()
  })

  it('keeps the flow steps non-increasing and shows the stock once', () => {
    const restore = atWidth(1200)
    render(<ExposureFlowViz result={seededFlow} />)
    const received = screen.getByRole('link', { name: /Findings received/ })
    const newOrReopened = screen.getByRole('link', { name: /^New or reopened/ })
    expect(received).toHaveTextContent('1,634')
    expect(newOrReopened).toHaveTextContent('346')
    expect(screen.getAllByText('760')).toHaveLength(1)
    expect(screen.queryByText(/not part of the period/)).not.toBeInTheDocument()
    restore()
  })
})

describe('flow layout bands', () => {
  it('follow the visual’s own width: one column, then core and outcomes, then three columns', async () => {
    const { flowBand, FLOW_MID, FLOW_WIDE } = await import('../flow-parts')
    expect(flowBand(0)).toBe('narrow')
    expect(flowBand(FLOW_MID - 1)).toBe('narrow')
    expect(flowBand(FLOW_MID)).toBe('mid')
    expect(flowBand(FLOW_WIDE - 1)).toBe('mid')
    expect(flowBand(FLOW_WIDE)).toBe('wide')
  })

  it('the container query classes use the same widths as the bands', async () => {
    const fs = await import('node:fs')
    const path = await import('node:path')
    const { FLOW_MID, FLOW_WIDE } = await import('../flow-parts')
    const { INTAKE_SIDE } = await import('../intake-viz')
    const files: Array<[string, number]> = [
      ['exposure-flow-viz.tsx', FLOW_MID],
      ['intake-viz.tsx', INTAKE_SIDE],
    ]
    for (const [file, side] of files) {
      const src = fs.readFileSync(path.join(__dirname, '..', file), 'utf8')
      const used = [...src.matchAll(/@min-\[(\d+)px\]/g)].map((m) => Number(m[1]))
      for (const w of used) expect([FLOW_MID, FLOW_WIDE, INTAKE_SIDE, 420, 990, 1100]).toContain(w)
      expect(used).toContain(side)
    }
  })

  it('an unhealthy source says so on its own row, under its name', () => {
    const { container } = render(<IntakeViz result={{ shape: 'intake', intake }} />)
    const note = screen.getAllByText(/Stale, last|Failed/)[0]
    const row = note.closest('a')
    expect(row).not.toBeNull()
    // The note sits on its own line under the name, not beside the count.
    expect(row?.children[1]?.contains(note)).toBe(false)
    expect(row?.children[0]?.contains(note)).toBe(false)
    expect(container.querySelector('[data-band]')).toHaveAttribute('data-band', 'narrow')
  })
})

describe('source wires follow the rows that are listed', () => {
  let restore: () => void
  beforeEach(() => {
    restore = atWidth(1200)
  })
  afterEach(() => restore())

  const withZeros: FlowResult = {
    ...flow,
    intake: {
      ...intake,
      sources: [
        ...(intake.sources ?? []),
        source({ id: 'sensor:zero-a', tool: 'zero-a', origin: 'sensor', received: 0, created: 0 }),
        source({ id: 'sensor:zero-b', tool: 'zero-b', origin: 'sensor', received: 0, created: 0 }),
      ],
    },
  }
  const sourceWires = () =>
    [...document.querySelectorAll('[data-wire-key]')]
      .map((g) => g.getAttribute('data-wire-key'))
      .filter((k) => k?.startsWith('w:s:'))
  const wireOf = (k: string) => document.querySelector(`[data-wire-key="w:s:${k}"]`)

  it('draws a wire per listed row, and none for the rows folded under "with nothing"', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={withZeros} />)
    // Listed by default: a thin still dashed wire each, anchored on their rows.
    expect(sourceWires()).toHaveLength(5)
    expect(wireOf('sensor:zero-a')?.querySelector('path')?.getAttribute('stroke-dasharray')).toBe(
      '4 4'
    )
    expect(wireOf('sensor:zero-a')?.querySelector('.animate-flow-light')).toBeNull()

    await user.click(screen.getByTestId('ranked-zeros'))
    await waitFor(() => expect(wireOf('sensor:zero-a')).toBeNull())
    // Collapsed: exactly the visible non-zero sources keep their wire.
    expect(document.querySelectorAll('li[data-key^="s:"]')).toHaveLength(3)
    expect(sourceWires()).toHaveLength(3)

    await user.click(screen.getByTestId('ranked-zeros'))
    await waitFor(() => expect(sourceWires()).toHaveLength(5))
  })
})

describe('sub-figures of an outcome', () => {
  let restore: () => void
  beforeEach(() => {
    restore = atWidth(1200)
  })
  afterEach(() => restore())

  it('Past SLA (a part of Open) never gets its own thread from the rings', () => {
    render(<ExposureFlowViz result={flow} />)
    const keys = [...document.querySelectorAll('[data-wire-key]')].map((p) =>
      p.getAttribute('data-wire-key')
    )
    expect(keys).toContain('w:o:open')
    expect(keys).toContain('w:o:fixed')
    expect(keys).not.toContain('w:o:past_sla')
    expect(document.querySelector('[data-wire-in="o:past_sla"]')).toBeNull()
    // Still listed under Open, as a link with its own count.
    expect(hrefOf(/^Past SLA 43$/)).toBe(flow.past_sla.drill)
  })
})

describe('source wires after toggling findings and assets', () => {
  const ROW_H = 50
  const STALE = 900
  const live: Array<{ finished: Promise<void>; done: () => void }> = []
  const shifted = new WeakSet<Element>()
  const protoRect = HTMLElement.prototype.getBoundingClientRect
  const protoAnimate = (HTMLElement.prototype as { animate?: unknown }).animate
  const protoAnims = (HTMLElement.prototype as { getAnimations?: unknown }).getAnimations

  const toggled: FlowResult = {
    ...flow,
    intake: {
      ...intake,
      sources: [
        source({ id: 'sensor:nuclei', tool: 'nuclei', origin: 'sensor', received: 400 }),
        source({ id: 'sensor:dnsx', tool: 'dnsx', origin: 'sensor', received: 0, assets: 0 }),
        source({
          id: 'sensor:subfinder',
          tool: 'subfinder',
          origin: 'sensor',
          received: 0,
          assets: 9000,
          kind: 'discovery',
        }),
      ],
    },
  }

  // A layout the test controls: a row sits at its place in the list, plus the
  // transform of a slide that has not finished (the ranked bars' FLIP).
  const rowTop = (el: Element) => {
    const li = el.closest('li')
    const idx = li ? [...li.parentElement!.children].indexOf(li) : 0
    return idx * ROW_H + (li && shifted.has(li) ? STALE : 0)
  }
  const rect = (x: number, y: number, w: number, h: number) =>
    ({
      x,
      y,
      left: x,
      top: y,
      right: x + w,
      bottom: y + h,
      width: w,
      height: h,
      toJSON: () => ({}),
    }) as DOMRect

  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: HTMLElement
    ) {
      if (this.dataset.wireOut) return rect(0, rowTop(this), 300, 44)
      if (this.hasAttribute('data-wire-main')) return rect(0, rowTop(this), 300, 44)
      if (this.dataset.wireIn === 'ring') return rect(600, 200, 1, 1)
      if (this.tagName === 'LI') return rect(0, rowTop(this), 300, 44)
      return rect(0, 0, 1200, 600)
    })
    Object.assign(HTMLElement.prototype, {
      animate(this: HTMLElement) {
        shifted.add(this)
        let done!: () => void
        const finished = new Promise<void>((res) => {
          done = () => {
            shifted.delete(this)
            res()
          }
        })
        live.push({ finished, done })
        return { finished }
      },
      getAnimations: () => [...live],
    })
    try {
      window.localStorage.clear()
    } catch {
      /* no storage */
    }
  })
  afterEach(() => {
    vi.restoreAllMocks()
    live.length = 0
    Object.assign(HTMLElement.prototype, { animate: protoAnimate, getAnimations: protoAnims })
    HTMLElement.prototype.getBoundingClientRect = protoRect
  })

  const starts = () =>
    [...document.querySelectorAll('[data-wire-key^="w:s:"]')].map((g) => {
      const d = g.querySelector('path')!.getAttribute('d')!
      const m = /^M([\d.-]+) ([\d.-]+)/.exec(d)!
      const end = /([\d.-]+) ([\d.-]+)$/.exec(d)!
      return {
        key: g.getAttribute('data-wire-key')!.replace('w:', ''),
        y: Number(m[2]),
        endY: Number(end[2]),
        endX: Number(end[1]),
      }
    })
  const expectWiresOnRows = () => {
    const wires = starts()
    expect(wires.length).toBe(3)
    for (const w of wires) {
      const li = document.querySelector(`li[data-key="${w.key}"]`)!
      expect(w.y).toBe(rowTop(li) + 22)
      expect(w.endY).toBe(200.5)
      expect(w.endX).toBeGreaterThan(0)
    }
  }

  it('starts every wire at its own row after findings, assets and findings again', async () => {
    const user = userEvent.setup()
    render(<ExposureFlowViz result={toggled} />)
    expectWiresOnRows()
    for (const name of ['Assets', 'Findings']) {
      await user.click(screen.getByRole('button', { name }))
      // The slide is still running: the wires have not settled on it yet.
      act(() => live.splice(0).forEach((a) => a.done()))
      await waitFor(expectWiresOnRows)
    }
  })
})

describe('source wires of the Sources card: rows of different heights', () => {
  const protoRect = HTMLElement.prototype.getBoundingClientRect
  const rect = (y: number, h: number, w = 300, x = 0) =>
    ({
      x,
      y,
      left: x,
      top: y,
      right: x + w,
      bottom: y + h,
      width: w,
      height: h,
      toJSON: () => ({}),
    }) as DOMRect
  const CARD_H = 1000
  const MAIN_H = 44
  const NOTE_H = 20
  const GAP = 2
  // Row tops follow the real flow: a stale row is taller by its note line.
  const layoutOf = (list: Element) => {
    let y = 10
    const tops = new Map<Element, { top: number; h: number }>()
    for (const li of [...list.children]) {
      const stale = li.querySelector('[data-health="stale"]') != null
      const h = MAIN_H + (stale ? NOTE_H : 0)
      tops.set(li, { top: y, h })
      y += h + GAP
    }
    return tops
  }
  const place = (el: HTMLElement) => {
    const li = el.closest('li')
    if (!li) return null
    return layoutOf(li.parentElement!).get(li)!
  }
  const SUMMARY = { y: 300, x: 700 }

  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: HTMLElement
    ) {
      if (this.dataset.wireIn === 'summary') return rect(SUMMARY.y, 1, 1, SUMMARY.x)
      if (this.hasAttribute('data-wire-main')) {
        const p = place(this)
        return p ? rect(p.top, MAIN_H) : rect(0, 0)
      }
      if (this.dataset.wireOut) {
        const p = place(this)
        return p ? rect(p.top, p.h) : rect(0, 0)
      }
      return rect(0, CARD_H, 1200)
    })
    try {
      window.localStorage.clear()
    } catch {
      /* no storage */
    }
  })
  afterEach(() => {
    vi.restoreAllMocks()
    HTMLElement.prototype.getBoundingClientRect = protoRect
  })

  const names = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']
  const many = (stale: string[], received?: (n: string, i: number) => number): IntakeData => ({
    ...intake,
    sources: names.map((n, i) =>
      source({
        id: `sensor:${n}`,
        tool: n,
        origin: 'sensor',
        received: received ? received(n, i) : 1000 - i * 50,
        health: stale.includes(n) ? 'stale' : 'ok',
      })
    ),
  })
  const wires = () =>
    [...document.querySelectorAll('[data-wire-key]')].map((g) => {
      const d = g.querySelector('path')!.getAttribute('d')!
      const a = /^M([\d.-]+) ([\d.-]+)/.exec(d)!
      const b = /([\d.-]+) ([\d.-]+)$/.exec(d)!
      return {
        key: g.getAttribute('data-wire-key')!.replace('w:', ''),
        health: g.getAttribute('data-wire'),
        motion: g.getAttribute('data-wire-motion'),
        light: g.querySelector('.animate-flow-light') != null,
        y: Number(a[2]),
        endX: Number(b[1]),
        endY: Number(b[2]),
      }
    })
  const expectOnOwnRows = () => {
    const ws = wires()
    for (const w of ws) {
      const li = document.querySelector(`li[data-key="${w.key}"]`)!
      const p = layoutOf(li.parentElement!).get(li)!
      // The centre of the name and bar, not of the row with its note line.
      expect(w.y).toBe(p.top + MAIN_H / 2)
      expect(w.endY).toBe(SUMMARY.y + 0.5)
      expect(w.endX).toBe(SUMMARY.x)
      expect(w.y).toBeGreaterThanOrEqual(0)
      expect(w.y).toBeLessThanOrEqual(CARD_H)
    }
    return ws
  }

  it('starts every wire at its own row, with and without the stale note line', async () => {
    render(<IntakeViz result={{ shape: 'intake', intake: many(['a', 'c']) }} />)
    await waitFor(() => expect(wires().length).toBeGreaterThan(0))
    const ws = expectOnOwnRows()
    // Only the listed rows have a wire: the rest sit behind "Show all".
    expect(ws).toHaveLength(document.querySelectorAll('li[data-key^="s:"]').length)
    expect(ws.length).toBeLessThan(names.length)
    expect(ws.find((w) => w.key === 's:sensor:a')?.health).toBe('stale')
  })

  it('gives rows behind "Show all" a wire only once listed, and removes it on "Show fewer"', async () => {
    const user = userEvent.setup()
    render(<IntakeViz result={{ shape: 'intake', intake: many(['b']) }} />)
    await waitFor(() => expect(wires().length).toBeGreaterThan(0))
    const folded = wires().length
    expect(document.querySelector('[data-wire-key="w:s:sensor:h"]')).toBeNull()
    await user.click(screen.getByRole('button', { name: /show all/i }))
    await waitFor(() => expect(wires()).toHaveLength(names.length))
    expectOnOwnRows()
    await user.click(screen.getByRole('button', { name: /show fewer/i }))
    await waitFor(() => expect(wires()).toHaveLength(folded))
    expect(document.querySelector('[data-wire-key="w:s:sensor:h"]')).toBeNull()
    expectOnOwnRows()
  })

  it('re-measures when a data refresh makes a row stale (taller) and when the toggle changes', async () => {
    const user = userEvent.setup()
    const { rerender } = render(<IntakeViz result={{ shape: 'intake', intake: many([]) }} />)
    await waitFor(() => expect(wires().length).toBeGreaterThan(0))
    expectOnOwnRows()
    rerender(<IntakeViz result={{ shape: 'intake', intake: many(['a', 'b']) }} />)
    await waitFor(() => {
      expect(wires().find((w) => w.key === 's:sensor:a')?.health).toBe('stale')
      expectOnOwnRows()
    })
    const assets = screen.queryByRole('button', { name: 'Assets' })
    if (assets) {
      await user.click(assets)
      await waitFor(expectOnOwnRows)
    }
  })

  it('moves the light from source to target only on healthy wires with data; the rest stay still', async () => {
    render(
      <IntakeViz
        result={{
          shape: 'intake',
          intake: many(['b'], (n) => (n === 'c' ? 0 : 500)),
        }}
      />
    )
    await waitFor(() => expect(wires().length).toBeGreaterThan(0))
    const zeros = screen.queryByTestId('ranked-zeros')
    if (zeros && !document.querySelector('[data-wire-key="w:s:sensor:c"]')) {
      await userEvent.setup().click(zeros)
    }
    await waitFor(() =>
      expect(document.querySelector('[data-wire-key="w:s:sensor:c"]')).not.toBeNull()
    )
    const by = (k: string) => wires().find((w) => w.key === `s:sensor:${k}`)!
    expect(by('a')).toMatchObject({ health: 'ok', motion: 'on', light: true })
    expect(by('b')).toMatchObject({ health: 'stale', motion: 'off', light: false })
    expect(by('c')).toMatchObject({ health: 'ok', motion: 'off', light: false })
    const dash = document
      .querySelector('[data-wire-key="w:s:sensor:c"] path')
      ?.getAttribute('stroke-dasharray')
    expect(dash).toBe('4 4')
    const stale = document.querySelector('[data-wire-key="w:s:sensor:b"] path')
    expect(stale?.getAttribute('stroke')).toBe('var(--warning)')
    expect(stale?.getAttribute('stroke-dasharray')).toBe('1 5')
    // The light runs along the same path as its wire, so source to target.
    const g = document.querySelector('[data-wire-key="w:s:sensor:a"]')!
    const [base, light] = [...g.querySelectorAll('path')]
    expect(light.getAttribute('d')).toBe(base.getAttribute('d'))
  })

  it('has no motion under prefers-reduced-motion', async () => {
    const prev = window.matchMedia
    window.matchMedia = ((q: string) => ({
      matches: q.includes('prefers-reduced-motion'),
      media: q,
      addEventListener: () => {},
      removeEventListener: () => {},
    })) as unknown as typeof window.matchMedia
    render(<IntakeViz result={{ shape: 'intake', intake: many([]) }} />)
    await waitFor(() => expect(wires().length).toBeGreaterThan(0))
    for (const w of wires()) {
      expect(w.light).toBe(false)
      expect(w.motion).toBe('off')
    }
    window.matchMedia = prev
  })

  it('draws no wire whose anchor lies outside the card', async () => {
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: HTMLElement
    ) {
      if (this.dataset.wireIn === 'summary') return rect(300, 1, 1, 700)
      if (this.hasAttribute('data-wire-main') || this.dataset.wireOut) return rect(5000, 44)
      return rect(0, 400, 1200)
    })
    render(<IntakeViz result={{ shape: 'intake', intake: many([]) }} />)
    await new Promise((r) => setTimeout(r, 20))
    expect(wires()).toHaveLength(0)
  })
})

describe('Exposure flow wires and light', () => {
  const protoRect = HTMLElement.prototype.getBoundingClientRect
  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({
      width: 1200,
      height: 400,
      top: 0,
      left: 0,
      right: 1200,
      bottom: 400,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect)
  })
  afterEach(() => {
    vi.restoreAllMocks()
    HTMLElement.prototype.getBoundingClientRect = protoRect
  })
  it('carries the light on wires with data (sources and outcomes), still dashed for none', async () => {
    render(<ExposureFlowViz result={flow} />)
    await waitFor(() => expect(document.querySelector('[data-wire-key^="w:s:"]')).not.toBeNull())
    const lit = [...document.querySelectorAll('[data-wire-key]')].filter(
      (g) => g.getAttribute('data-wire-motion') === 'on'
    )
    expect(lit.length).toBeGreaterThan(0)
    for (const g of lit) expect(g.querySelector('.animate-flow-light')).not.toBeNull()
  })

  it('runs the light on every outcome wire with a figure, not on an empty one', async () => {
    render(<ExposureFlowViz result={{ ...flow, accepted: { ...flow.accepted, value: 0 } }} />)
    await waitFor(() => expect(document.querySelector('[data-wire-key^="w:o:"]')).not.toBeNull())
    const motion = Object.fromEntries(
      [...document.querySelectorAll('[data-wire-key^="w:o:"]')].map((g) => [
        g.getAttribute('data-wire-key'),
        g.getAttribute('data-wire-motion'),
      ])
    )
    expect(motion).toEqual({
      'w:o:open': 'on',
      'w:o:in_progress': 'on',
      'w:o:fixed': 'on',
      'w:o:accepted': 'off',
      'w:o:false_positive': 'on',
    })
  })
})
