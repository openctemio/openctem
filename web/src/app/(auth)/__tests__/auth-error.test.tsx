import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { I18nProvider } from '@/context/i18n-provider'
import AuthError from '../error'

vi.mock('@/lib/error-reporting', () => ({ reportRouteError: vi.fn() }))
vi.mock('@/features/shared/components/report-problem', () => ({ ReportProblem: () => null }))

describe('the error page of sign-in', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  // A link to /login from /login changes nothing on the screen.
  it('loads the sign-in page again, also from the sign-in page', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, pathname: '/login', assign })
    render(
      <I18nProvider locale="en">
        <AuthError error={new Error('x')} reset={vi.fn()} />
      </I18nProvider>
    )
    await userEvent.click(screen.getByRole('button', { name: 'Back to sign in' }))
    expect(assign).toHaveBeenCalledExactlyOnceWith('/login')
  })
})
