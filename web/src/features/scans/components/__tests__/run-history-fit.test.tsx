/**
 * Recent runs is one line that is never cut (owner report 2026-11-30, /scans:
 * ten run glyphs pushed the success rate past the column's edge, cut to one
 * stroke). The rate's room is always kept; when the cell is narrower than
 * every glyph, the oldest glyphs step aside, whole. The row publishes its
 * whole width so a content-sized column asks for every glyph and the rate.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { TooltipProvider } from '@/components/ui/tooltip'
import { RunHistory } from '../run-history'

const GLYPH_W = 10
const RATE_W = 32

let rowWidth = 400
const offset = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth')
const client = Object.getOwnPropertyDescriptor(Element.prototype, 'clientWidth')

beforeEach(() => {
  rowWidth = 400
  // jsdom has no layout: a glyph is 10 px, the rate 32 px, the row `rowWidth`.
  Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
    configurable: true,
    get() {
      const el = this as HTMLElement
      if (el.dataset.fitKey !== undefined) return GLYPH_W
      return /\d+%/.test(el.textContent ?? '') && el.dataset.slot !== 'run-history' ? RATE_W : 0
    },
  })
  Object.defineProperty(Element.prototype, 'clientWidth', {
    configurable: true,
    get() {
      return (this as HTMLElement).dataset?.slot === 'run-history' ? rowWidth : 0
    },
  })
})

afterEach(() => {
  if (offset) Object.defineProperty(HTMLElement.prototype, 'offsetWidth', offset)
  if (client) Object.defineProperty(Element.prototype, 'clientWidth', client)
})

// Newest first, as the API sends them.
const runs = (n: number) =>
  Array.from({ length: n }, (_, i) => ({
    id: `r${i}`,
    status: 'completed',
    created_at: `2026-11-${String(28 - i).padStart(2, '0')}T08:00:00Z`,
  }))

function draw(n: number) {
  return render(
    <TooltipProvider>
      <RunHistory runs={runs(n)} />
    </TooltipProvider>
  )
}

const glyphKeys = () =>
  Array.from(document.querySelectorAll<HTMLElement>('[data-fit-key]')).map((e) => e.dataset.fitKey)

describe('RunHistory on one line', () => {
  it('shows every glyph and the rate when the row has room', () => {
    draw(10)
    expect(glyphKeys()).toHaveLength(10)
    expect(screen.getByRole('img')).toHaveTextContent('100%')
  })

  it('keeps the rate and drops the oldest glyphs when the row is narrow', () => {
    // 100 px: the rate (32) and its gap (8) leave 60 px, five glyphs with
    // their 2 px gaps (58); the newest five stay, oldest first on screen.
    rowWidth = 100
    draw(10)
    expect(glyphKeys()).toEqual(['r4', 'r3', 'r2', 'r1', 'r0'])
    expect(screen.getByRole('img')).toHaveTextContent('100%')
  })

  it('publishes the whole row width for a content-sized column', () => {
    rowWidth = 60
    draw(10)
    const row = document.querySelector<HTMLElement>('[data-slot="run-history"]')!
    // Ten glyphs, nine gaps, the rate and its gap.
    expect(row.dataset.fitNatural).toBe(String(10 * GLYPH_W + 9 * 2 + RATE_W + 8))
    expect(row.className).toContain('whitespace-nowrap')
  })

  it('keeps the whole run list in the accessible name', () => {
    rowWidth = 40
    draw(10)
    expect(screen.getByRole('img').getAttribute('aria-label')).toMatch(/10/)
  })
})
