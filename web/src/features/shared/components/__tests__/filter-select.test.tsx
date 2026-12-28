import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { FilterSelect } from '../filter-select'

const options = [
  { value: 'pending' as const, label: 'Pending', count: 3 },
  { value: 'approved' as const, label: 'Approved', count: 0 },
]

describe('FilterSelect', () => {
  it('reads as a filter token with the current value', () => {
    render(<FilterSelect label="Status" value="pending" options={options} onChange={() => {}} />)
    expect(screen.getByRole('button', { name: 'Status: Pending' })).toBeInTheDocument()
    expect(document.querySelector('[data-slot=filter-select]')).toHaveAttribute(
      'data-filtered',
      'true'
    )
  })

  it('keeps a long key on one line, cut inside the box with its text as the title', () => {
    render(
      <FilterSelect label="A rather long key" value="" options={options} onChange={() => {}} />
    )
    const key = document.querySelector('[data-slot=filter-select-label]')
    expect(key).toHaveClass('truncate', 'min-w-0')
    expect(key).toHaveAttribute('title', 'A rather long key')
  })

  it('clears back to every row', () => {
    const onChange = vi.fn()
    render(<FilterSelect label="Status" value="pending" options={options} onChange={onChange} />)
    fireEvent.click(screen.getByRole('button', { name: 'Clear Status' }))
    expect(onChange).toHaveBeenCalledWith('')
  })

  it('shows All and no clear button when nothing is filtered', () => {
    render(<FilterSelect label="Status" value="" options={options} onChange={() => {}} />)
    expect(screen.getByRole('button', { name: 'Status: All' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Clear Status' })).not.toBeInTheDocument()
  })

  // Owner reports 2026-11-27 ("Target: All" in a box sized for "Known
  // exploited", chevron mid-way) and the list header's no-jump rule, then
  // owner report 2026-12-22 (a visible hole between two filters): the place in
  // the toolbar keeps one width, the token fills it, its chevron at the end.
  it('fills a place sized by every value and the clear button, chevron at the end', () => {
    const { rerender } = render(
      <FilterSelect label="Status" value="" options={options} onChange={() => {}} />
    )
    const slot = document.querySelector('[data-slot=filter-select-slot]') as HTMLElement
    const place = slot.querySelector('[data-slot=filter-select-place]') as HTMLElement
    const token = slot.querySelector('[data-slot=filter-select]') as HTMLElement
    // The invisible place is in the flow and sizes the slot; the token is
    // drawn over its start (out of the flow), no empty room between boxes.
    expect(slot).toHaveClass('relative', 'inline-flex')
    expect(place).toHaveClass('invisible')
    expect(place).toHaveAttribute('aria-hidden', 'true')
    expect(token).toHaveClass('absolute', 'inset-0')
    expect(token).not.toHaveClass('start-0')
    // The place holds every value (up to 7rem) and the clear button's square.
    const sized = Array.from(
      place.querySelectorAll('[data-slot=toolbar-slot] > [aria-hidden=true]')
    )
    expect(sized.map((el) => el.getAttribute('data-label'))).toEqual(['All', 'Pending', 'Approved'])
    expect(place.querySelector('.aspect-square')).not.toBeNull()
    // The place adds no text to the page (generated content only).
    expect(place).toHaveTextContent(/^$/)
    // The token: the trigger takes the box, the chevron sits at its end.
    const trigger = screen.getByRole('button', { name: 'Status: All' })
    expect(trigger).toHaveClass('flex-1')
    expect(trigger.lastElementChild).toHaveClass('ms-auto')
    expect(trigger.lastElementChild?.tagName.toLowerCase()).toBe('svg')
    expect(token.querySelector('.aspect-square')).toBeNull()
    rerender(<FilterSelect label="Status" value="pending" options={options} onChange={() => {}} />)
    // Same square as the place keeps: the token's own height, as wide as tall.
    expect(document.querySelector('[data-slot=filter-select-clear]')).toHaveClass(
      'aspect-square',
      'me-1',
      'shrink-0'
    )
  })

  it('keeps no room for a clear button it never shows', () => {
    render(
      <FilterSelect
        label="Show"
        value="pending"
        options={options}
        clearable={false}
        onChange={() => {}}
      />
    )
    const place = document.querySelector('[data-slot=filter-select-place]') as HTMLElement
    expect(place.querySelector('.aspect-square')).toBeNull()
  })

  it('lists every value with its count and picks one', async () => {
    const onChange = vi.fn()
    render(
      <FilterSelect label="Status" value="" options={options} allCount={3} onChange={onChange} />
    )
    await userEvent.click(screen.getByRole('button', { name: 'Status: All' }))
    const approved = await screen.findByRole('menuitemradio', { name: /Approved/ })
    expect(approved).toHaveTextContent('0')
    await userEvent.click(approved)
    expect(onChange).toHaveBeenCalledWith('approved')
  })

  it('always keeps a value when it is not clearable', async () => {
    render(
      <FilterSelect
        label="Show"
        value="pending"
        options={options}
        clearable={false}
        onChange={() => {}}
      />
    )
    expect(screen.queryByRole('button', { name: 'Clear Show' })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show: Pending' }))
    await screen.findByRole('menuitemradio', { name: /Approved/ })
    expect(screen.queryByRole('menuitemradio', { name: /^All/ })).not.toBeInTheDocument()
  })

  it('as a base chip folds its key on a narrow toolbar and keeps it in the name', () => {
    render(
      <FilterSelect
        label="Practice"
        value="pending"
        options={options}
        clearable={false}
        foldLabel
        onChange={() => {}}
      />
    )
    const trigger = screen.getByRole('button', { name: 'Practice: Pending' })
    expect(trigger.querySelector('span')).toHaveClass('@max-4xl/toolbar:hidden')
  })

  it('reads its fallback label when no value is chosen (a saved view sets it)', () => {
    render(
      <FilterSelect
        label="State"
        value=""
        allLabel="Set by the view"
        options={options}
        clearable={false}
        onChange={() => {}}
      />
    )
    expect(screen.getByRole('button', { name: 'State: Set by the view' })).toBeInTheDocument()
  })

  it('folded with nothing chosen shows its key instead of All, and keeps "State: All" as its name', () => {
    render(<FilterSelect label="State" value="" options={options} foldLabel onChange={() => {}} />)
    const trigger = screen.getByRole('button', { name: 'State: All' })
    const key = trigger.querySelector('[data-slot=filter-select-key]') as HTMLElement
    expect(key).toHaveTextContent('State')
    // Shown only while the key ("State:") is folded away, where "All" hides.
    expect(key).toHaveClass(
      'hidden',
      '@max-4xl/toolbar:inline',
      'group-data-[fold=true]/toolbar:inline'
    )
    expect(key.previousElementSibling).toHaveTextContent('All')
    expect(key.previousElementSibling).toHaveClass(
      '@max-4xl/toolbar:hidden',
      'group-data-[fold=true]/toolbar:hidden'
    )
    // The key sizes the place too, so folding moves nothing.
    const sized = Array.from(
      document.querySelectorAll(
        '[data-slot=filter-select-place] [data-slot=toolbar-slot] > [aria-hidden=true]'
      )
    ).map((el) => el.getAttribute('data-label'))
    expect(sized).toEqual(['All', 'Pending', 'Approved', 'State'])
  })

  it('folded with a chosen value shows the value', () => {
    render(
      <FilterSelect label="State" value="pending" options={options} foldLabel onChange={() => {}} />
    )
    const trigger = screen.getByRole('button', { name: 'State: Pending' })
    expect(trigger.querySelector('[data-slot=filter-select-key]')).toBeNull()
    expect(trigger.querySelector('[data-slot=filter-select-value]')).toHaveTextContent('Pending')
  })

  it('the key never stands in without foldLabel, or for a select that always has a value', () => {
    const first = render(
      <FilterSelect label="State" value="" options={options} onChange={() => {}} />
    )
    expect(document.querySelector('[data-slot=filter-select-key]')).toBeNull()
    first.unmount()
    render(
      <FilterSelect
        label="State"
        value=""
        allLabel="Set by the view"
        options={options}
        clearable={false}
        foldLabel
        onChange={() => {}}
      />
    )
    expect(document.querySelector('[data-slot=filter-select-key]')).toBeNull()
    expect(document.querySelector('[data-slot=toolbar-slot] [data-label="State"]')).toBeNull()
  })

  // The token is the control height with a 1 px border; a trigger of h-full
  // stopped inside it (34 px on a phone, under the 36 px touch height).
  it("gives the trigger and the clear button the token's full height, border included", () => {
    render(<FilterSelect label="Status" value="pending" options={options} onChange={() => {}} />)
    const trigger = screen.getByRole('button', { name: 'Status: Pending' })
    const clear = screen.getByRole('button', { name: 'Clear Status' })
    for (const el of [trigger, clear]) {
      expect(el).toHaveClass('-my-px', 'h-[calc(100%+2px)]')
      expect(el).not.toHaveClass('h-full')
      expect(el).not.toHaveClass('size-7')
    }
    // Icon-only, so a square: as wide as the token is tall.
    expect(clear).toHaveClass('aspect-square')
    expect(clear).not.toHaveClass('w-7')
  })
})
