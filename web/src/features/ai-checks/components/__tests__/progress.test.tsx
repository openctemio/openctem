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
  it('gives being asked and in line as two numbers, the speed and the last answer', () => {
    render(
      <ProgressScreen
        check={aiCheck({
          counts: counts({ asking: 8, in_line: 12 }),
          per_minute: 20,
          last_answer_at: at(3),
        })}
      />
    )
    expect(screen.getByText('Being asked now: 8')).toBeVisible()
    expect(screen.getByText('In line: 12')).toBeVisible()
    expect(screen.getByText('About 20 answers a minute.')).toBeVisible()
    expect(screen.getByText(/Last answer/)).toHaveTextContent('3 minutes ago')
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
    const list = screen.getByRole('list', { name: 'Being asked, no answer yet' })
    expect(screen.getByText('Being asked, no answer yet')).toBeVisible()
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
    expect(screen.queryByText(/Being asked|In line|a minute|Last answer/)).toBeNull()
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
    expect(
      screen.getByText('Nothing to do. It goes on by itself at 19:00, Indochina Time.')
    ).toBeVisible()
    expect(screen.queryByText(/asks again|Next try/)).toBeNull()
  })

  it('gives way to a stop', () => {
    const notice = checkNotice(aiCheck({ held: 'person', hours_open_at: at(-60) }))
    expect(notice?.reason).toBe('person')
  })
})
