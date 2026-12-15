/**
 * The Labels cell is one line at the table's row height (owner report
 * 2026-11-30, /assets: chips stacked onto four lines, "Google Tag M" cut with
 * no ellipsis, "+ Add label" on a line of its own). As many whole chips as the
 * cell holds, then "+N"; each chip capped with an ellipsis and its full text
 * in the tooltip and the accessible name; "Add label" a compact icon button
 * whose room is always kept.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { LabelChips } from '../label-chips'
import { ChipLine } from '../chip-line'

const CHIP_W = 60

let rowWidth = 150
const offset = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth')
const client = Object.getOwnPropertyDescriptor(Element.prototype, 'clientWidth')

beforeEach(() => {
  rowWidth = 150
  // jsdom has no layout: every fitted item is 60 px, the row `rowWidth`.
  Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
    configurable: true,
    get() {
      return (this as HTMLElement).dataset.fitKey !== undefined ? CHIP_W : 0
    },
  })
  Object.defineProperty(Element.prototype, 'clientWidth', {
    configurable: true,
    get() {
      const slot = (this as HTMLElement).dataset?.slot
      return slot === 'label-chips' || slot === 'chip-line' ? rowWidth : 0
    },
  })
})

afterEach(() => {
  if (offset) Object.defineProperty(HTMLElement.prototype, 'offsetWidth', offset)
  if (client) Object.defineProperty(Element.prototype, 'clientWidth', client)
})

const labels = ['HSTS', 'Nginx', 'Elementor:3.2', 'Google Tag Manager']

describe('LabelChips on one line', () => {
  it('shows the chips that fit, then "+N" with the rest', () => {
    // 150 px: "+N" (40) + one 60 px chip + gap fit; a second chip does not.
    render(<LabelChips labels={labels} />)
    const row = document.querySelector('[data-slot="label-chips"]')!
    expect(row.className).toContain('flex-nowrap')
    expect(row.className).not.toContain('flex-wrap ')
    expect(screen.getByText('HSTS')).toBeInTheDocument()
    expect(screen.queryByText('Nginx')).toBeNull()
    expect(
      screen.getByRole('button', {
        name: 'labels, 3 more: Nginx, Elementor:3.2, Google Tag Manager',
      })
    ).toHaveTextContent('+3')
    expect(row).toHaveAttribute('data-folded', '3')
  })

  it('shows every chip when they all fit, with no "+N"', () => {
    rowWidth = 400
    render(<LabelChips labels={labels} />)
    for (const l of labels) expect(screen.getByText(l)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /more labels/ })).toBeNull()
  })

  it('folds by the width measured, not a fixed count', () => {
    rowWidth = 240
    render(<LabelChips labels={labels} />)
    // 240 is short of all four (252): "+N" (40) and three 60 px chips with their gaps fit.
    expect(screen.getByText('Elementor:3.2')).toBeInTheDocument()
    expect(screen.queryByText('Google Tag Manager')).toBeNull()
    expect(screen.getByRole('button', { name: /^labels, 1 more/ })).toHaveTextContent('+1')
  })

  it('keeps room for "Add label" so a chip never sits under it', () => {
    // 150 - 28 (Add) = 122: "+N" and one chip only.
    rowWidth = 150
    render(<LabelChips labels={labels} onSave={vi.fn()} />)
    expect(screen.getByText('HSTS')).toBeInTheDocument()
    expect(screen.queryByText('Nginx')).toBeNull()
    // Without the add button's room two chips would have fitted at 190.
    rowWidth = 190
    render(<LabelChips labels={labels} onSave={vi.fn()} />)
    expect(screen.getAllByText('HSTS')).toHaveLength(2)
    expect(screen.queryByText('Elementor:3.2')).toBeNull()
  })

  it('tells a content-sized column the width of every chip', () => {
    rowWidth = 100
    render(<LabelChips labels={labels} onSave={vi.fn()} />)
    const row = document.querySelector('[data-slot="label-chips"]')!
    // 4 chips, 3 gaps, the add button's 28.
    expect(row).toHaveAttribute('data-fit-natural', String(4 * CHIP_W + 3 * 4 + 28))
  })

  it('shows the first label cut beside "+N" rather than "+N" alone', () => {
    // 100 px: no whole chip fits beside "+N" (40 + 4 + 60 = 104), but 56 px
    // of the first label do (owner 2026-12-01: "+4" beside 300 px of room).
    rowWidth = 100
    render(<LabelChips labels={labels} />)
    expect(screen.getByText('HSTS')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^labels, 3 more/ })).toHaveTextContent('+3')
    const first = document.querySelector('[data-fit-key="HSTS"]')!
    expect(first.className).toContain('min-w-0')
    expect(first.className).not.toContain('shrink-0')
  })

  it('folds to "+N" alone only when not even 48 px of a label fit', () => {
    rowWidth = 91
    render(<LabelChips labels={labels} />)
    expect(screen.queryByText('HSTS')).toBeNull()
    expect(screen.getByRole('button', { name: /^labels, 4 more/ })).toHaveTextContent('+4')
  })

  it('measures every chip whole before it folds (a cut first chip is not its width)', () => {
    // A chip allowed to shrink collapses to 0 px while every chip is drawn:
    // were the first chip shrinkable then, it would never be measured and
    // the row would never fold.
    Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
      configurable: true,
      get() {
        const el = this as HTMLElement
        if (el.dataset.fitKey === undefined) return 0
        return el.className.includes('shrink-0') ? CHIP_W : 0
      },
    })
    render(<LabelChips labels={labels} />)
    expect(screen.getByText('HSTS')).toBeInTheDocument()
    expect(screen.queryByText('Nginx')).toBeNull()
    expect(document.querySelector('[data-slot="label-chips"]')).toHaveAttribute('data-folded', '3')
  })
})

describe('LabelChips names and caps', () => {
  it('caps each chip with an ellipsis and keeps the full text reachable', () => {
    rowWidth = 400
    render(<LabelChips labels={['Google Tag Manager']} />)
    const text = screen.getByText('Google Tag Manager')
    expect(text.className).toContain('truncate')
    const tag = text.closest('[data-slot="tag"]')!
    expect(tag.className).toContain('max-w-40')
    expect(tag).toHaveAttribute('title', 'Google Tag Manager')
  })

  it('names a filter chip by its full label', () => {
    rowWidth = 400
    render(<LabelChips labels={['Google Tag Manager']} onLabelClick={vi.fn()} />)
    const chip = screen.getByRole('button', { name: 'Filter the list by "Google Tag Manager"' })
    expect(chip).toHaveAttribute('title', 'Filter the list by "Google Tag Manager"')
    expect(chip.className).toContain('max-w-40')
  })

  it('is a compact icon button named "Add label", shown on hover, focus and touch', () => {
    render(<LabelChips labels={['prod']} onSave={vi.fn()} />)
    const add = screen.getByRole('button', { name: 'Add label' })
    expect(add).toHaveAttribute('data-slot', 'add-label')
    expect(add).toHaveTextContent('')
    expect(add.className).toContain('size-6')
    expect(add.className).toContain('opacity-0')
    expect(add.className).toContain('focus-visible:opacity-100')
    expect(add.className).toContain('pointer-coarse:opacity-100')
    expect(add.className).toContain('[tr:hover_&]:opacity-100')
    // It opens the add popover from the keyboard as well.
    fireEvent.click(add)
    expect(screen.getByRole('textbox', { name: 'Add label' })).toBeInTheDocument()
  })

  it('shows the empty dash only when nothing can be added', () => {
    const { unmount } = render(<LabelChips labels={[]} />)
    expect(screen.getByText('—')).toBeInTheDocument()
    unmount()
    render(<LabelChips labels={[]} onSave={vi.fn()} />)
    expect(screen.queryByText('—')).toBeNull()
    expect(screen.getByRole('button', { name: 'Add label' })).toBeInTheDocument()
  })
})

describe('ChipLine', () => {
  const items = ['a.example.com', 'b.example.com', 'c.example.com'].map((n) => ({
    key: n,
    text: n,
    node: <span>{n}</span>,
  }))

  it('folds to the width and counts values beyond the page in "+N"', () => {
    rowWidth = 150
    render(<ChipLine label="names" items={items} extra={4} />)
    expect(screen.getByText('a.example.com')).toBeInTheDocument()
    expect(screen.queryByText('b.example.com')).toBeNull()
    expect(
      screen.getByRole('button', { name: 'names, 6 more: b.example.com, c.example.com' })
    ).toHaveTextContent('+6')
  })

  it('shows every value when they fit', () => {
    rowWidth = 400
    render(<ChipLine label="names" items={items} />)
    expect(screen.getByText('c.example.com')).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
  })
})
