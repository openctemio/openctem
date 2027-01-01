import type { ReactNode } from 'react'
import { describe, expect, it } from 'vitest'
import { render as rtlRender, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'

import type { UpgradeAdvice as Advice } from '../../api/types'
import { UpgradeAdvice } from '../upgrade-advice'

// The real messages: a count of one and of several read differently.
const render = (ui: ReactNode, locale: 'en' | 'vi' = 'en') =>
  rtlRender(<I18nProvider locale={locale}>{ui}</I18nProvider>)

const advice = (over: Partial<Advice>): Advice => ({
  version: '2.17.1',
  breaking: false,
  complete: false,
  open: 3,
  fixes: 1,
  other_version: 0,
  no_known_fix: 0,
  not_comparable: 0,
  only_older: 0,
  ...over,
})

describe('UpgradeAdvice', () => {
  it('says how much a version fixes and what stays open', () => {
    render(
      <UpgradeAdvice
        advice={advice({
          other_version: 1,
          no_known_fix: 1,
          complete_version: '3.0.0',
          complete_breaking: true,
          complete_fixes: 2,
        })}
      />
    )
    expect(screen.getByText('fixes 1 of 3 open vulnerabilities')).toBeInTheDocument()
    expect(screen.getByText('3.0.0 fixes 2 of 3')).toBeInTheDocument()
    expect(screen.getByText('1 has no known fix')).toBeInTheDocument()
    expect(screen.queryByText(/fixes all/)).toBeNull()
  })

  it('says why the others stay when no higher version fixes more', () => {
    const stuck = advice({ version: '3.0.0', breaking: true, other_version: 2 })
    const { unmount } = render(<UpgradeAdvice advice={stuck} />)
    expect(screen.getByText('fixes 1 of 3 open vulnerabilities')).toBeInTheDocument()
    expect(screen.getByText('2 are fixed only in another version')).toBeInTheDocument()
    unmount()
    render(<UpgradeAdvice advice={stuck} />, 'vi')
    expect(screen.getByText('2 lỗ hổng chỉ được sửa ở phiên bản khác')).toBeInTheDocument()
  })

  // Nothing that stays open may be left without a reason on the page.
  const groups = ['other_version', 'no_known_fix', 'not_comparable', 'only_older'] as const
  it.each(groups.flatMap((g) => [1, 2].flatMap((n) => [[g, n] as const])))(
    'has a line for the group %s with %i',
    (group, n) => {
      for (const locale of ['en', 'vi'] as const) {
        const { container, unmount } = render(
          <UpgradeAdvice advice={advice({ open: 1 + n, [group]: n })} />,
          locale
        )
        const lines = [...container.querySelectorAll('p')].map((p) => p.textContent ?? '')
        expect(lines, `${locale} ${group}`).toHaveLength(1)
        expect(lines[0]).toMatch(new RegExp(`(^|\\D)${n}(\\D|$)`))
        unmount()
      }
    }
  )

  it('says "all" only when the server says complete', () => {
    render(<UpgradeAdvice advice={advice({ complete: true, fixes: 3 })} />)
    expect(screen.getByText('fixes all 3 open vulnerabilities')).toBeInTheDocument()
  })

  it('names a single open vulnerability in the singular', () => {
    render(<UpgradeAdvice advice={advice({ complete: true, open: 1, fixes: 1 })} />)
    expect(screen.getByText('fixes the open vulnerability')).toBeInTheDocument()
  })

  it('says why when no version can be advised', () => {
    render(
      <UpgradeAdvice advice={advice({ version: '', fixes: 0, not_comparable: 1, only_older: 2 })} />
    )
    expect(screen.getByText('Fix published, version cannot be compared: 1')).toBeInTheDocument()
    expect(
      screen.getByText('Known fixes are all older than the installed version: 2')
    ).toBeInTheDocument()
    expect(screen.queryByText(/open vulnerabilities/)).toBeNull()
  })
})
