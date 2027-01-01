import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { Pencil } from 'lucide-react'

import { CollapsedEventsRow, EventRow } from '../activity-items'
import type { ActivityEventItem } from '../../types'

const item: ActivityEventItem = {
  kind: 'event',
  id: 'e1',
  at: new Date(Date.now() - 2 * 3600_000).toISOString(),
  actor: { id: 'u1', name: 'Le Ha', kind: 'user' },
  icon: Pencil,
  summary: 'changed status',
}

/** The space before the time belongs to the text, so a time that wraps starts at the text's edge. */
describe('the time of an activity row', () => {
  it.each([
    ['one event', <EventRow key="e" item={item} />],
    [
      'a folded run',
      <CollapsedEventsRow key="c" items={[item]} actors={['Le Ha']} onExpand={() => {}} />,
    ],
  ])('carries no margin of its own: %s', (_name, row) => {
    render(row)
    const time = screen.getByText(/hours ago/)
    expect(time.className).not.toMatch(/\bm[sxl]-/)
    expect(time.previousElementSibling?.className).toContain('me-2')
  })
})

/** A reason written in lines is read in lines. */
describe('the detail of an activity row', () => {
  it('keeps its line breaks', () => {
    render(<EventRow item={{ ...item, detail: 'Fixed in 2.1.\nChecked again.' }} />)
    const detail = screen.getByText(/Fixed in 2\.1/)
    expect(detail.textContent).toBe('Fixed in 2.1.\nChecked again.')
    expect(detail).toHaveClass('whitespace-pre-line')
  })
})
