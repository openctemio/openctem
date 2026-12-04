import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'

vi.mock('@/lib/error-reporting', () => ({ reportRouteError: vi.fn() }))
vi.mock('../report-problem', () => ({ ReportProblem: () => null }))

import { reportRouteError } from '@/lib/error-reporting'
import { RouteErrorCard } from '../route-error-card'

describe('RouteErrorCard', () => {
  it('says it in plain words, never an internal route name, and reports the route', async () => {
    const reset = vi.fn()
    render(
      <I18nProvider locale="en">
        <RouteErrorCard error={new TypeError('x')} reset={reset} route="/scoping" />
      </I18nProvider>
    )
    expect(screen.getByText('This page could not be shown')).toBeInTheDocument()
    expect(screen.queryByText(/scoping/i)).toBeNull()
    expect(reportRouteError).toHaveBeenCalledWith(expect.anything(), '/scoping', {
      section: 'scoping',
    })
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(reset).toHaveBeenCalled()
  })

  it('speaks Vietnamese', () => {
    render(
      <I18nProvider locale="vi">
        <RouteErrorCard error={new TypeError('x')} reset={vi.fn()} route="/discovery" />
      </I18nProvider>
    )
    expect(screen.getByText('Không thể hiển thị trang này')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Thử lại' })).toBeInTheDocument()
  })

  it('can send the viewer somewhere better than the browser history', async () => {
    const onBack = vi.fn()
    render(
      <I18nProvider locale="en">
        <RouteErrorCard
          error={new TypeError('x')}
          reset={vi.fn()}
          route="/pentest"
          back={{ label: 'Back to campaigns', onBack }}
        />
      </I18nProvider>
    )
    await userEvent.click(screen.getByRole('button', { name: 'Back to campaigns' }))
    expect(onBack).toHaveBeenCalled()
  })
})

describe('route group error boundaries', () => {
  const APP = join(__dirname, '../../../../app/(dashboard)')
  function boundaries(dir: string, out: string[] = []): string[] {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name)
      if (statSync(full).isDirectory()) boundaries(full, out)
      else if (name === 'error.tsx') out.push(full)
    }
    return out
  }

  it('every dashboard error.tsx renders the one shared card', () => {
    const files = boundaries(APP)
    expect(files.length).toBeGreaterThanOrEqual(7)
    for (const f of files) expect(readFileSync(f, 'utf8'), f).toContain('<RouteErrorCard')
  })
})
