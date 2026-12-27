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
    const list = screen.getByRole('list', { name: 'Being asked now' })
    expect(within(list).getByRole('link', { name: 'Weak cipher' })).toHaveAttribute(
      'href',
      '/findings/f1'
    )
  })

  it('says nothing it was not told', () => {
    render(<ProgressScreen check={aiCheck()} />)
    expect(screen.queryByText(/Being asked|In line|a minute|Last answer/)).toBeNull()
  })
})

describe('a work outside its hours', () => {
  it('says that it waits and when it goes on by itself', () => {
    const check = aiCheck({ hours_open_at: new Date(Date.now() + 3_600_000).toISOString() })
    const notice = checkNotice(check)
    expect(notice).toMatchObject({ reason: 'outside_hours', waits: true, action: null })
    render(<CheckNoticeBand notice={notice!} />)
    expect(screen.getByText('Waiting: outside its hours')).toBeVisible()
    expect(screen.getByText(/It goes on by itself at/)).toBeVisible()
    expect(screen.queryByText(/Next try/)).toBeNull()
  })

  it('gives way to a stop', () => {
    const notice = checkNotice(aiCheck({ held: 'person', hours_open_at: at(-60) }))
    expect(notice?.reason).toBe('person')
  })
})
