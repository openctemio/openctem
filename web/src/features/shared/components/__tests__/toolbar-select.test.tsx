import { beforeAll, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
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
      options={OPTIONS}
      onValueChange={onValueChange}
      iconOnlyBelow="@5xl/toolbar"
    />
  )
  return screen.getByRole('combobox', { name: /^Group by/ })
}

describe('ToolbarSelect', () => {
  beforeAll(() => {
    // jsdom has no layout: Radix Select scrolls the chosen option into view
    // and asks about pointer capture.
    Element.prototype.scrollIntoView ??= () => {}
    Element.prototype.hasPointerCapture ??= () => false
    Element.prototype.releasePointerCapture ??= () => {}
  })

  it('shows the value only; "Group by" is in its name and tooltip', () => {
    const trigger = renderGroup('none')
    expect(trigger).toHaveTextContent(/^No grouping$/)
    expect(trigger).toHaveAccessibleName('Group by: No grouping')
    expect(trigger).toHaveAttribute('title', 'Group by: No grouping')
  })

  it('names the chosen dimension', () => {
    const trigger = renderGroup('severity')
    expect(trigger).toHaveTextContent(/^Severity$/)
    expect(trigger).toHaveAccessibleName('Group by: Severity')
  })

  it('keeps the width of its widest value, whatever is chosen', () => {
    const trigger = renderGroup('none')
    // Every value laid out invisibly in one cell: the widest sets the width,
    // so choosing a value never moves the header.
    const slot = trigger.querySelector('[data-slot="toolbar-slot"]') as HTMLElement
    expect(slot).not.toBeNull()
    expect(
      [...slot.querySelectorAll('[aria-hidden="true"][data-label]')].map((h) =>
        h.getAttribute('data-label')
      )
    ).toEqual(['No grouping', 'CVE', 'Severity', 'Component'])
    // Clamped between 6rem and 16rem; no width of its own.
    expect(trigger).toHaveClass('min-w-24', 'max-w-64')
    expect(trigger.className).not.toMatch(/(^|\s)w-(\d|\[)/)
    const value = slot.lastElementChild as HTMLElement
    expect(value).toHaveClass('w-0', 'min-w-full', 'truncate')
  })

  it('heads its list with "Group by" and passes the value through unchanged', async () => {
    const onValueChange = vi.fn()
    const trigger = renderGroup('none', onValueChange)
    await userEvent.click(trigger)
    const list = await screen.findByRole('listbox')
    expect(within(list).getByText('Group by')).toBeInTheDocument()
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
