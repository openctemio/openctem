import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'

import { aiCheck } from '../../__tests__/fixtures'
import { checkNotice } from '../../lib/check-view'
import { CheckNoticeBand } from '../check-notice-band'
import { ProgressScreen } from '../progress-screen'

const at = (minutesAgo: number) => new Date(Date.now() - minutesAgo * 60_000).toISOString()
const counts = (over: Record<string, number>) => ({ ...aiCheck().counts, ...over })

// docs/specs/ai-check-findings.md: the page of a work says what is happening.
describe('ProgressScreen while it works', () => {
  it('says in one line how many are being asked and how fast, without the queue', () => {
    render(
      <ProgressScreen
        check={aiCheck({
          counts: counts({ asking: 8, in_line: 12 }),
          per_minute: 20,
          last_answer_at: at(3),
        })}
      />
    )
    expect(screen.getByText('Being asked: 8 findings, about 20 answers a minute')).toBeVisible()
    expect(screen.queryByText(/In line/)).toBeNull()
    // One small line for the tokens and the last answer.
    const last = screen.getByText(/Last answer/)
    expect(last).toHaveTextContent('3 minutes ago')
    expect(last.closest('p')).toHaveTextContent(/Tokens used/)
  })

  // Answered, those the AI cannot tell among them, and those that failed for
  // good are done; the two rows are those.
  it('counts as done what the two rows below add up to', () => {
    render(
      <ProgressScreen
        check={aiCheck({
          counts: counts({
            total: 5_000,
            left_out: 400,
            answered: 2_140,
            failed: 7,
            verdicts: { likely_false_positive: 905, real: 930, cannot_tell: 305 } as never,
          }),
        })}
      />
    )
    expect(screen.getByText('Findings done: 2,147 of 4,600')).toBeVisible()
    expect(screen.getByRole('meter')).toHaveAttribute('aria-valuenow', '2147')
    expect(screen.getByText('1,835')).toBeVisible()
    expect(screen.getByText('312')).toBeVisible()
  })

  it('does not repeat the number of the only reason for leaving out', () => {
    render(
      <ProgressScreen
        check={aiCheck({
          counts: counts({ left_out: 400, left_out_reasons: { closed: 400 } as never }),
        })}
      />
    )
    expect(screen.getByText('closed')).toBeVisible()
    expect(screen.queryByText('400 closed')).toBeNull()
  })

  it('says how many more are being asked than it names', () => {
    const now = Array.from({ length: 8 }, (_, i) => ({
      finding_id: `f${i}`,
      title: `Finding ${i}`,
      severity: 'high' as const,
      since: at(1),
    }))
    const { rerender } = render(
      <ProgressScreen check={aiCheck({ counts: counts({ asking: 11 }), now })} />
    )
    expect(screen.getByText('and 3 more findings')).toBeVisible()
    rerender(<ProgressScreen check={aiCheck({ counts: counts({ asking: 8 }), now })} />)
    expect(screen.queryByText(/more finding/)).toBeNull()
  })

  it('has its buttons at the end of the first row', () => {
    render(<ProgressScreen check={aiCheck()} actions={<button type="button">Pause</button>} />)
    const row = screen.getByRole('button', { name: 'Pause' }).closest('[data-slot="ai-work-head"]')
    expect(row).toHaveTextContent(/Findings done/)
  })

  it('names the findings at the model, with links', () => {
    render(
      <ProgressScreen
        check={aiCheck({
          counts: counts({ asking: 1, in_line: 0 }),
          now: [{ finding_id: 'f1', title: 'Weak cipher', severity: 'high', since: at(1) }],
        })}
      />
    )
    // The list says what it is: these are asked, none of them is answered.
    const list = screen.getByRole('list', { name: 'Being asked: 1 finding' })
    expect(screen.getByText('Being asked: 1 finding')).toBeVisible()
    expect(within(list).getByRole('link', { name: 'Weak cipher' })).toHaveAttribute(
      'href',
      '/findings/f1'
    )
  })

  it('gives the time left directly under the bar, before the tokens and the speed', () => {
    render(
      <ProgressScreen
        check={aiCheck({ per_minute: 20, time: { seconds_left: 7_200, basis: 'last_hour' } })}
      />
    )
    const time = screen.getByTestId('ai-check-time')
    expect(time).toHaveAttribute('title', 'At the speed of the last hour.')
    expect(within(time).getByText('At the speed of the last hour.')).toHaveClass('sr-only')
    expect(screen.getByRole('meter').compareDocumentPosition(time)).toBe(
      Node.DOCUMENT_POSITION_FOLLOWING
    )
    expect(time.compareDocumentPosition(screen.getByText(/Tokens used/))).toBe(
      Node.DOCUMENT_POSITION_FOLLOWING
    )
  })

  it('keeps a figure and its small line together, the button after them', () => {
    render(<ProgressScreen check={aiCheck()} />)
    const detail = screen.getByText(/likely false positive/)
    expect(detail.compareDocumentPosition(screen.getByRole('link', { name: 'Look at them' }))).toBe(
      Node.DOCUMENT_POSITION_FOLLOWING
    )
  })

  it('says nothing it was not told', () => {
    render(<ProgressScreen check={aiCheck()} />)
    expect(screen.queryByText(/Being asked|a minute|Last answer/)).toBeNull()
  })
})

describe('a work outside its hours', () => {
  it('says once that it goes on by itself, at the hour and in the zone it was set in', () => {
    const check = aiCheck({
      hours: { from: '19:00', to: '07:00', zone: 'Asia/Ho_Chi_Minh' },
      hours_open_at: new Date(Date.now() + 3_600_000).toISOString(),
    })
    const notice = checkNotice(check)
    expect(notice).toMatchObject({ reason: 'outside_hours', waits: true, action: null })
    render(<CheckNoticeBand notice={notice!} />)
    expect(screen.getByText('Waiting: outside its hours')).toBeVisible()
    expect(screen.getByText('Nothing to do. It goes on by itself at 19:00, GMT+7.')).toBeVisible()
    expect(screen.queryByText(/asks again|Next try/)).toBeNull()
  })

  it('gives way to a stop', () => {
    const notice = checkNotice(aiCheck({ held: 'person', hours_open_at: at(-60) }))
    expect(notice?.reason).toBe('person')
  })
})
