import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { PriorityBadge } from '@/components/ui/priority-badge'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import { SignalChip, DueChip } from '@/components/ui/signal-chip'
import { KevBadge } from '@/components/ui/kev-badge'
import { ToneChip, type Tone } from '@/components/ui/tone-chip'
import { TooltipProvider } from '@/components/ui/tooltip'
import { SlaDueChip } from '@/features/sla/components/sla-due-chip'
import { SlaStatusBadge } from '@/features/sla/components/sla-status-badge'
import { FindingTurnPerson } from '@/features/findings/components/finding-turn'
import { STATUS_TONES } from '@/lib/status-colors'
import { DashedCircleGlyph } from '@/components/ui/status-glyphs'
import { ChipList } from '@/features/assets/components/service-cells/chip-list'

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fb?: string, vars?: Record<string, string | number>) => {
      let s = typeof fb === 'string' ? fb : _k
      for (const [n, v] of Object.entries(vars ?? {})) s = s.replace(`{${n}}`, String(v))
      return s
    },
  }),
}))

/*
 * The chips of a list row: one height (20), radius 4, and a fill or an edge,
 * never both.
 */
const classes = (el: Element) => el.className.split(/\s+/)

function expectRowBox(el: Element) {
  expect(classes(el)).toContain('h-5')
  expect(classes(el)).toContain('rounded-sm')
}

/** True when the element draws an edge a reader can see. */
function hasEdge(el: Element) {
  const c = classes(el)
  return c.some((x) => x === 'border' || x === 'border-dashed') && !c.includes('border-transparent')
}

/** True when the element has a fill. A token fill that resolves to none counts as none. */
function hasFill(el: Element) {
  return classes(el).some((x) => /^bg-/.test(x) && x !== 'bg-transparent')
}

const get = (root: ParentNode, sel: string) => root.querySelector(sel) as HTMLElement

describe('row chips', () => {
  it.each(['P0', 'P1', 'P2', 'P3'] as const)('priority %s is a 20px box', (cls) => {
    const { container } = render(<PriorityBadge priorityClass={cls} />)
    expectRowBox(get(container, '[data-slot="priority-badge"]'))
  })

  it('the unprioritised dash is the same box', () => {
    const { container } = render(<PriorityBadge priorityClass={null} />)
    expectRowBox(get(container, '[data-slot="priority-badge"]'))
  })

  it.each(STATUS_TONES)('status %s is a 20px box with no visible edge', (tone) => {
    const { container } = render(
      <StatusLozenge tone={tone} icon={DashedCircleGlyph} label="x" />
    )
    const el = get(container, '[data-slot="status-lozenge"]')
    expectRowBox(el)
    expect(classes(el)).not.toContain('border')
  })

  it('signals are an icon and text with no frame', () => {
    const { container } = render(
      <>
        <KevBadge />
        <KevBadge pastDue />
        <SignalChip>Internet-facing</SignalChip>
        <DueChip dueAt="2026-01-01T00:00:00Z" now={new Date('2026-01-05T00:00:00Z')} />
      </>
    )
    const chips = [...container.children]
    expect(chips).toHaveLength(4)
    for (const el of chips) {
      expect(classes(el)).toContain('h-5')
      expect(hasEdge(el)).toBe(false)
      expect(hasFill(el)).toBe(false)
      expect(el.innerHTML).not.toContain('border-l')
    }
  })

  const TONES: Tone[] = ['danger', 'caution', 'ok', 'info', 'neutral', 'quiet']
  it.each(TONES)('tone %s has a fill or an edge, never both', (tone) => {
    for (const dashed of [false, true]) {
      const { container, unmount } = render(<ToneChip tone={tone} dashed={dashed} label="x" />)
      const el = get(container, '[data-slot="tone-chip"]')
      expectRowBox(el)
      expect(hasEdge(el) && hasFill(el)).toBe(false)
      expect(hasEdge(el) || hasFill(el)).toBe(true)
      unmount()
    }
  })

  const HOUR = 3_600_000
  const sla = (status: string, offset: number) => {
    const { container } = render(
      <TooltipProvider>
        <SlaDueChip status={status} deadline={new Date(Date.now() + offset).toISOString()} />
      </TooltipProvider>
    )
    return get(container, '[data-slot="sla-countdown"]')
  }

  it('far from due is quiet text; due soon is warning text; neither has a box', () => {
    const far = sla('on_track', 240 * HOUR)
    expect(classes(far)).toContain('text-muted-foreground')
    expect(hasEdge(far) || hasFill(far)).toBe(false)
    const soon = sla('warning', 20 * HOUR)
    expect(classes(soon)).toContain('text-warning')
    expect(hasEdge(soon) || hasFill(soon)).toBe(false)
  })

  it.each(['overdue', 'exceeded'])('%s is a pale red fill with no edge', (status) => {
    const el = sla(status, -72 * HOUR)
    expectRowBox(el)
    expect(classes(el)).toContain('bg-tone-danger-bg')
    expect(classes(el)).toContain('text-tone-danger-fg')
    expect(hasEdge(el)).toBe(false)
  })

  it('the state word without a deadline is a box of the same height', () => {
    const { container } = render(<SlaStatusBadge status="overdue" />)
    const el = container.firstElementChild as HTMLElement
    expectRowBox(el)
    expect(hasEdge(el) && hasFill(el)).toBe(false)
  })

  it('a turn with no person name is secondary text; a name is not', () => {
    const none = render(<FindingTurnPerson turn="check" />)
    expect(classes(screen.getByTitle('Waiting for review'))).toContain('text-muted-foreground')
    none.unmount()
    render(<FindingTurnPerson turn="fix" fixer={{ name: 'Sam Rivera' }} />)
    expect(classes(screen.getByTitle('Sam Rivera, fix'))).not.toContain('text-muted-foreground')
  })

  it('keeps 8px between chips, since a chip with no frame needs the space', () => {
    const { container } = render(
      <ChipList label="signals" items={[{ key: 'a', text: 'KEV', node: <KevBadge /> }]} />
    )
    expect(classes(get(container, '[data-slot="chip-list"]'))).toContain('gap-2')
  })
})
