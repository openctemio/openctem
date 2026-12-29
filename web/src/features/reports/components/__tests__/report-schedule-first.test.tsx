/**
 * The first report schedule: "New schedule" sits in the empty state of the
 * list. The dialog it opened closed again in the same moment, so an
 * organization without a schedule could not make one.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ReportSchedulesSection } from '../report-schedules-section'

vi.mock('../../hooks/use-report-schedules', () => ({
  useReportSchedules: () => ({
    schedules: [],
    isLoading: false,
    error: undefined,
    createSchedule: vi.fn(),
    toggleSchedule: vi.fn(),
    deleteSchedule: vi.fn(),
  }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

// jsdom has no layout: every element counts as drawn on the screen.
beforeEach(() => {
  const box = { top: 10, bottom: 46, height: 36, left: 0, right: 100, width: 100 }
  vi.spyOn(Element.prototype, 'getClientRects').mockReturnValue([box] as unknown as DOMRectList)
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockReturnValue(box as DOMRect)
})
afterEach(() => vi.restoreAllMocks())

it('opens the form from the empty list, keeps it open and keeps what is typed', async () => {
  const user = userEvent.setup()
  render(<ReportSchedulesSection />)
  await user.click(screen.getByRole('button', { name: 'New schedule' }))
  await new Promise((done) => setTimeout(done, 50))
  expect(screen.getByRole('dialog', { name: 'New report schedule' })).toBeInTheDocument()
  await user.type(screen.getByLabelText('Name'), 'Weekly')
  expect(screen.getByLabelText('Name')).toHaveValue('Weekly')
})
