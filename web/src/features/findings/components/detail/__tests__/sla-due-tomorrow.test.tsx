/**
 * The time left stands under the deadline's date, so the two must not
 * contradict each other: a deadline early tomorrow once read "due today".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { SlaDue } from '../finding-properties'

/** The viewer's own clock, whatever the zone of the machine. */
const local = (day: number, hour: number) => new Date(2026, 11, day, hour)

describe('SlaDue at 22:00 on 26 December', () => {
  beforeEach(() => vi.useFakeTimers({ now: local(26, 22), toFake: ['Date'] }))
  afterEach(() => vi.useRealTimers())

  it.each([
    ['en', 'due at 01:00 tomorrow', local(27, 1), 'Dec 27, 2026', 'In 3 hours'],
    ['vi', 'due at 01:00 tomorrow', local(27, 1), '27 thg 12, 2026', 'Còn 3 giờ'],
    ['en', 'due in more than two days', local(30, 23), 'Dec 30, 2026', 'In 4 days'],
    ['vi', 'due in more than two days', local(30, 23), '30 thg 12, 2026', 'Còn 4 ngày'],
  ] as const)('%s, %s', async (locale, _, deadline, date, left) => {
    const { container } = render(
      <I18nProvider locale={locale}>
        <SlaDue deadline={deadline.toISOString()} status="on_track" />
      </I18nProvider>
    )
    expect(await screen.findByText(left)).toBeInTheDocument()
    expect(container).toHaveTextContent(`${date}${left}`)
    expect(container).not.toHaveTextContent(/today|hôm nay/i)
  })
})
