import { render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'

import { I18nProvider } from '@/context/i18n-provider'
import RootError from '../error'

vi.mock('@/lib/error-reporting', () => ({ reportRouteError: vi.fn() }))

it("is written in the page's language", () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  render(
    <I18nProvider locale="vi">
      <RootError error={Object.assign(new Error('x'), { digest: 'abc1' })} reset={vi.fn()} />
    </I18nProvider>
  )
  expect(screen.getByRole('heading', { name: 'Đã xảy ra lỗi' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Về trang chủ' })).toBeInTheDocument()
  expect(screen.getByText('Mã lỗi: abc1')).toBeInTheDocument()
  expect(screen.queryByText(/Something went wrong|Try again|Go home|Error ID/)).toBeNull()
})
