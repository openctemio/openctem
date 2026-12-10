/**
 * A missing time that parses (a Go zero time, the Unix epoch) renders the
 * kit's empty cell, never "almost 57 years ago" (wordlists, detection rules,
 * import mappings).
 */
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { RelativeTime } from '../relative-time'

describe('RelativeTime zero and epoch times', () => {
  it.each([
    ['Go zero time', '0001-01-01T00:00:00Z'],
    ['Unix epoch', '1970-01-01T00:00:00Z'],
    ['epoch plus a second', '1970-01-01T00:00:01Z'],
    ['epoch as a Date', new Date(0)],
    ['invalid string', 'not a date'],
  ])('%s renders EmptyCell', (_label, value) => {
    const { container } = render(<RelativeTime date={value} past />)
    expect(container.querySelector('[data-slot="empty-cell"]')).not.toBeNull()
    expect(container.querySelector('time')).toBeNull()
    expect(container.textContent).not.toMatch(/year/)
  })

  it('uses the caller hover text for the empty cell', () => {
    const { container } = render(<RelativeTime date="0001-01-01T00:00:00Z" emptyTitle="Never" />)
    expect(container.querySelector('[data-slot="empty-cell"]')?.getAttribute('title')).toBe('Never')
  })

  it('still renders a real time', () => {
    const { container } = render(<RelativeTime date={new Date(Date.now() - 3 * 86_400_000)} />)
    expect(container.querySelector('time')?.textContent).toMatch(/3 days ago/)
  })
})
