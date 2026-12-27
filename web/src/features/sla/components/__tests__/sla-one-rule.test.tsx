import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import { DueText } from '@/features/assistant/components/record-rows'
import { SlaDue } from '@/features/findings/components/detail'
import { SlaDueChip } from '../sla-due-chip'

const NOW = Date.parse('2026-12-26T12:00:00Z')
const HOUR = 3_600_000

/** The words of a finding's deadline: in the list, on its page, in an answer. */
function told(deadline: string) {
  const text = (ui: React.ReactElement, at: (root: HTMLElement) => Node | null | undefined) =>
    at(render(ui).container)?.textContent
  return {
    list: text(
      <SlaDueChip status="on_track" deadline={deadline} />,
      (r) => r.querySelector('[data-slot=sla-countdown]')?.lastChild
    ),
    page: text(<SlaDue status="on_track" deadline={deadline} />, (r) => r.querySelector('.block')),
    answer: text(<DueText due={deadline} />, (r) => r.firstElementChild),
  }
}

describe('one rule for the days of a deadline', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW)
  })
  afterEach(() => vi.useRealTimers())

  it.each([
    ['most of a day more than 14 days', 14 * 24 + 20, 'In 14 days'],
    ['a little more than 14 days', 14 * 24 + 1, 'In 14 days'],
    ['less than two days', 35.5, 'In 35 hours'],
    ['less than half a day', 5, 'In 5 hours'],
    ['late by a few hours', -5, '5 hours overdue'],
    ['late by most of a third day', -(2 * 24 + 20), '2 days overdue'],
  ])('%s', (_name, hours, words) => {
    expect(told(new Date(NOW + hours * HOUR).toISOString())).toEqual({
      list: words,
      page: words,
      answer: words,
    })
  })
})
