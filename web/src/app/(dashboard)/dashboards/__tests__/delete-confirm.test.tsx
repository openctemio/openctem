import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { deleteDashboard } from '@/features/dashboards/api/use-dashboards-api'
import DashboardsPage from '../page'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/features/dashboards/api/use-dashboards-api', () => ({
  useMyDashboards: () => ({
    data: {
      data: [{ id: 'd1', name: 'Ops wallboard', columns: 2, layout: [], is_default: false }],
    },
    isLoading: false,
  }),
  useMyDashboard: () => ({ data: undefined, isLoading: false }),
  useRevalidateDashboards: () => vi.fn(),
  createDashboard: vi.fn(),
  updateDashboard: vi.fn(),
  deleteDashboard: vi.fn(() => Promise.resolve()),
  setDefaultDashboard: vi.fn(),
  updateOrgDashboard: vi.fn(),
  useOrgDashboard: () => ({ data: undefined, isLoading: false }),
  useRevalidateAllDashboards: () => vi.fn(() => Promise.resolve()),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/features/dashboards/api/widget-spec', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/dashboards/api/widget-spec')>()),
  useWidgetCatalog: () => ({ data: undefined }),
}))

describe('Dashboards list delete', () => {
  it('asks before deleting a dashboard and names it', async () => {
    render(<DashboardsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Actions for Ops wallboard' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Delete' }))
    expect(deleteDashboard).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Delete dashboard "Ops wallboard"?')
    // A personal dashboard is the viewer's own: the text never says "for everyone".
    expect(dialog).not.toHaveTextContent(/everyone/)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Delete dashboard' }))
    await waitFor(() => expect(deleteDashboard).toHaveBeenCalledWith('d1'))
  })
})
