import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'
import { TimelineSection } from '../sheet-sections'

// updated_at moves when a scan writes the row, so the sheet must not call it a change.
const times = {
  firstSeen: '2026-12-01T08:00:00Z',
  lastSeen: '2026-12-20T08:00:00Z',
  createdAt: '2026-12-01T08:00:00Z',
  updatedAt: '2026-12-21T08:00:00Z',
}

describe('the asset timeline names the row write time for what it is', () => {
  it.each([
    ['en', 'Last written by the system', 'Updated'],
    ['vi', 'Hệ thống ghi lần cuối', 'Đã cập nhật'],
  ] as const)('in %s', (locale, label, old) => {
    render(
      <I18nProvider locale={locale}>
        <TimelineSection {...times} />
      </I18nProvider>
    )
    expect(screen.getByText(label)).toBeInTheDocument()
    expect(screen.queryByText(old)).not.toBeInTheDocument()
  })
})
