import { beforeAll, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Layers } from 'lucide-react'

import { ToolbarSelect } from '../toolbar-select'

const OPTIONS = [
  { value: 'none', label: 'No grouping' },
  { value: 'cve_id', label: 'CVE' },
  { value: 'severity', label: 'Severity' },
  { value: 'component_id', label: 'Component' },
] as const

function renderGroup(value: (typeof OPTIONS)[number]['value'], onValueChange = vi.fn()) {
  render(
    <ToolbarSelect
      icon={Layers}
      label="Group by"
      value={value}
      noneValue="none"
      options={OPTIONS}
      onValueChange={onValueChange}
      iconOnlyBelow="@5xl/toolbar"
      aria-label="Group findings"
    />
  )
  return screen.getByRole('combobox', { name: 'Group findings' })
}

describe('ToolbarSelect', () => {
  beforeAll(() => {
    // jsdom has no layout: Radix Select scrolls the chosen option into view
    // and asks about pointer capture.
    Element.prototype.scrollIntoView ??= () => {}
    Element.prototype.hasPointerCapture ??= () => false
    Element.prototype.releasePointerCapture ??= () => {}
  })

  it('reads the label alone while nothing is chosen, never the "none" option as a value', () => {
    const trigger = renderGroup('none')
    expect(trigger).toHaveTextContent(/^Group by$/)
    expect(trigger).toHaveAttribute('title', 'Group by')
  })

  it('reads the chosen dimension after the label', () => {
    const trigger = renderGroup('severity')
    expect(trigger).toHaveTextContent(/^Group by: Severity$/)
    expect(trigger).toHaveAttribute('title', 'Group by: Severity')
  })

  it('keeps the width of its widest text, whatever is chosen', () => {
    const trigger = renderGroup('none')
    // Every text it can show, laid out invisibly in one cell: the widest sets
    // the width, so choosing a value never moves the header.
    const slot = trigger.querySelector('[data-slot="toolbar-slot"]') as HTMLElement
    expect(slot).not.toBeNull()
    expect(
      [...slot.querySelectorAll('[aria-hidden="true"][data-label]')].map((h) =>
        h.getAttribute('data-label')
      )
    ).toEqual([
      'Group by',
      'Group by',
      'Group by: CVE',
      'Group by: Severity',
      'Group by: Component',
    ])
    // Clamped between 6rem and 16rem; no width of its own.
    expect(trigger).toHaveClass('min-w-24', 'max-w-64')
    expect(trigger.className).not.toMatch(/(^|\s)w-(\d|\[)/)
    // The value shown takes no width of its own and ends in an ellipsis.
    const value = slot.lastElementChild as HTMLElement
    expect(value).toHaveClass('w-0', 'min-w-full', 'truncate')
    expect(value).toHaveAttribute('title', 'Group by')
  })

  it('passes the option value through unchanged and lists "No grouping"', async () => {
    const onValueChange = vi.fn()
    const trigger = renderGroup('none', onValueChange)
    await userEvent.click(trigger)
    const list = await screen.findByRole('listbox')
    expect(list).toHaveTextContent('No grouping')
    // The list sizes to its options: no fixed floor, capped at 280 px.
    expect(list.className).not.toMatch(/min-w-\[8rem\]/)
    expect(list.className).toContain(
      'max-w-[min(max(17.5rem,var(--radix-select-trigger-width,0px))'
    )
    await userEvent.click(screen.getByRole('option', { name: 'Component' }))
    expect(onValueChange).toHaveBeenCalledWith('component_id')
  })
})
