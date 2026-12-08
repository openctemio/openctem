/**
 * A phone card's title is bounded by lines whatever shape the name cell
 * draws. Review 2026-12-08 at 390 px: a name drawn as a plain block
 * (`<div class="truncate">`) or as paragraphs ran on without limit once the
 * title lost its height cap, and pushed the card off the screen. Every shape
 * here must sit in the clamped title box, and every line of it must be one
 * that clamps itself to two lines (or the box's own two-line clamp when the
 * cell is a single line of text).
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import type { ColumnDef } from '@tanstack/react-table'
import { CARD_TITLE_LINE_SELECTOR, DataTable } from '../data-table'
import { StackedCell } from '../../stacked-cell'
import { BreakText } from '../../break-text'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })
beforeEach(() => setWidth(390))
afterEach(() => setWidth(1440))

type Row = { id: string }
const LONG = 'Payments gateway credential for the staging cluster '.repeat(40)

const SHAPES: Record<string, () => ReactNode> = {
  'bare text': () => LONG,
  'plain span': () => <span>{LONG}</span>,
  paragraph: () => <p>{LONG}</p>,
  block: () => <div>{LONG}</div>,
  'one-line block (truncate)': () => <div className="truncate font-medium">{LONG}</div>,
  'name and description paragraphs': () => (
    <div className="min-w-0">
      <p className="truncate font-medium">{LONG}</p>
      <p className="truncate text-xs text-muted-foreground">{LONG}</p>
    </div>
  ),
  link: () => <a href="/x">{LONG}</a>,
  'stacked cell': () => <StackedCell primary={LONG} secondary={LONG} truncate />,
  'e-mail': () => <BreakText>{`a.long-name@${'subsidiary.'.repeat(20)}example.com`}</BreakText>,
  'icon and text row': () => (
    <div className="flex items-center gap-2">
      <svg aria-hidden="true" />
      <span className="truncate">{LONG}</span>
    </div>
  ),
}

function renderTitle(cell: () => ReactNode) {
  const cols: ColumnDef<Row>[] = [
    {
      id: 'name',
      header: 'Name',
      meta: { kind: 'name', label: 'Name' },
      cell: () => cell(),
    },
  ]
  const { container } = render(
    <DataTable columns={cols} data={[{ id: '1' }]} getRowId={(r) => r.id} />
  )
  return container.querySelector<HTMLElement>('[data-slot="mobile-card-title"]')!
}

/** The element that bounds this text's lines, or null when nothing does. */
function lineOf(text: Text, box: HTMLElement): Element | null {
  for (let el = text.parentElement; el && el !== box; el = el.parentElement) {
    if (el.matches(CARD_TITLE_LINE_SELECTOR) || el.tagName === 'A') return el
  }
  // Text directly in the box (bare text, a span, an e-mail's parts): the
  // box is the line, and it clamps to two lines when it holds no block.
  return box.matches(':not(:has(div, p))') ? box : null
}

describe('phone card title: every shape is bounded by lines', () => {
  it.each(Object.entries(SHAPES))('%s', (_name, cell) => {
    const title = renderTitle(cell)
    const box = title.querySelector<HTMLElement>('[data-slot="mobile-card-title-text"]')
    expect(box, 'the cell is drawn inside the clamped title box').not.toBeNull()
    expect(box!.textContent).toBe(title.textContent)
    // The box is a line clamp (never a height cap): four lines for a
    // stacked title, two for a single line of text.
    expect(box!.className).toContain('line-clamp-4')
    expect(box!.className).toContain('[&:not(:has(div,p))]:line-clamp-2')
    expect(`${title.className} ${box!.className}`).not.toMatch(/max-h-|(^|\s)h-\d/)

    const walker = document.createTreeWalker(box!, NodeFilter.SHOW_TEXT)
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.textContent?.trim()) continue
      expect(
        lineOf(n as Text, box!),
        `"${n.textContent.slice(0, 30)}" has no two-line bound`
      ).not.toBeNull()
    }
  })

  it('globals.css clamps each title line to two lines with the same selector', () => {
    const css = readFileSync(path.join(__dirname, '../../../../../app/globals.css'), 'utf8')
    const flat = css.replace(/\s+/g, ' ')
    const rule = `[data-slot='mobile-card-title-text'] ${CARD_TITLE_LINE_SELECTOR} {`
    const at = flat.indexOf(rule)
    expect(at, 'the title line rule').toBeGreaterThan(-1)
    const body = flat.slice(at, flat.indexOf('}', at))
    expect(body).toContain('display: -webkit-box')
    expect(body).toContain('-webkit-line-clamp: 2')
    expect(body).toContain('overflow: hidden')
  })
})
