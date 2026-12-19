import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { CommandSeparator, Command, CommandList } from '../command'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../select'

// cmdk measures its list; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

/**
 * Two kit parts drew past the box they sit in and made a dialog or a sheet
 * body scroll sideways (layout detectors, 2026-12-19):
 *
 * - a select trigger is `w-fit`, as wide as its value, so a long value in a
 *   two-column row was wider than its column (New report schedule at 390 px,
 *   4 px of sideways scroll): it never grows past its box (`max-w-full`);
 * - the command separator carried `-mx-1`, 4 px past the list on each side:
 *   the person picker's sheet body scrolled sideways by 4 px and its desktop
 *   list was cut by 4 px (a negative margin belongs to a padded parent; this
 *   one sits in a list with no padding).
 */
describe('kit parts stay inside their box', () => {
  it('a select trigger never grows past its box', () => {
    render(
      <Select value="long">
        <SelectTrigger data-testid="trigger">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="long">A value much longer than its column</SelectItem>
        </SelectContent>
      </Select>
    )
    expect(screen.getByTestId('trigger').className).toMatch(/(^|\s)max-w-full(\s|$)/)
  })

  it('the command separator has no negative side margin', () => {
    const { container } = render(
      <Command>
        <CommandList>
          <CommandSeparator />
        </CommandList>
      </Command>
    )
    const separator = container.querySelector('[data-slot="command-separator"]') as HTMLElement
    expect(separator).not.toBeNull()
    expect(separator.className).not.toMatch(/(^|\s)-m[xse]-/)
  })
})
