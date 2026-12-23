/**
 * Owner report 2026-12-22: the labels of "Tickets out of step" were cut
 * ("Finding closed, issu..."). A bar's label has room for a whole short
 * sentence, wraps to a second line when it needs more, and keeps its full
 * text as the title; it is never a one-line ellipsis.
 */
import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { BarViz } from '../bar-viz'
import type { CategoryResult } from '../types'

const result: CategoryResult = {
  shape: 'category',
  ordinal: true,
  total: 5,
  rows: [{ key: 'finding_closed_issue_open', label: 'Finding closed, issue open', value: 5 }],
}

describe('BarViz labels', () => {
  it('keeps the whole label: room for a sentence, a second line, the text as title', () => {
    render(<BarViz result={result} />)
    const grid = document.querySelector('li .grid') as HTMLElement
    const label = grid.firstElementChild as HTMLElement
    expect(label).toHaveTextContent('Finding closed, issue open')
    expect(label.className).not.toMatch(/(^|\s)truncate(\s|$)/)
    expect(label.className).toContain('line-clamp-2')
    expect(label).toHaveAttribute('title', 'Finding closed, issue open')
    expect(grid.className).toContain('minmax(5rem,13rem)')
  })
})
