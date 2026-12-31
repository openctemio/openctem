/** What the page says after a CSV export, in the language of the page. */
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

import { useCsvExport } from '../use-csv-export'

const FIELDS = [{ header: 'Name', accessor: (r: { name: string }) => r.name }]

/** Exports `rows` rows on a page in `locale` and returns what it said. */
async function said(locale: string, rows: number) {
  toast.success.mockClear()
  toast.error.mockClear()
  const data = Array.from({ length: rows }, (_, i) => ({ name: `a${i}` }))
  const { result } = renderHook(() => useCsvExport(data, FIELDS, 'assets'), {
    wrapper: ({ children }: { children: ReactNode }) => (
      <I18nProvider locale={locale}>{children}</I18nProvider>
    ),
  })
  act(() => result.current.handleExport())
  const spoken = rows ? toast.success : toast.error
  await waitFor(() => expect(spoken).toHaveBeenCalledTimes(1))
  return spoken.mock.calls[0][0]
}

describe('useCsvExport', () => {
  beforeEach(() => {
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  })

  it.each([
    ['en', 10_000, 'Exported 10,000 rows'],
    ['en', 1, 'Exported 1 row'],
    ['en', 0, 'No data to export'],
    ['vi', 10_000, 'Đã xuất 10.000 dòng'],
    ['vi', 0, 'Không có dữ liệu để xuất'],
  ])('says in %s what it exported (%i rows)', async (locale, rows, text) => {
    expect(await said(locale, rows)).toBe(text)
  })
})
