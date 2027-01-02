import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Dashboard } from '../api/dashboards.types'
import { DashboardHome } from '../components/dashboard-home'
import { DASHBOARD_CHOICE_KEY } from '../landing'

// The ways out of the editor that are not links, and what the page shows when
// the lists of dashboards cannot be read.

// The open findings card reads its own summary; it has its own tests.
vi.mock('@/features/dashboard/components/current-open-findings', () => ({
  CurrentOpenFindings: () => null,
}))
vi.mock('@/lib/permissions', () => ({
  Permission: {
    DashboardsOrgView: 'dashboards:org:view',
    DashboardsOrgManage: 'dashboards:org:manage',
  },
  usePermissions: () => ({ can: () => false, canAny: () => false }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }))

const api = vi.hoisted(() => ({
  mine: [] as Dashboard[],
  error: undefined as Error | undefined,
  revalidate: vi.fn(() => Promise.resolve()),
}))
vi.mock('../api/use-dashboards-api', () => ({
  useDashboardHome: () => ({ status: 'failed' }),
  useMyDashboards: () => ({
    data: api.error ? undefined : { data: api.mine },
    error: api.error,
    isLoading: false,
  }),
  useOrgDashboards: () => ({ data: undefined, isLoading: false }),
  useRevalidateAllDashboards: () => api.revalidate,
  DASHBOARDS_KEY: '/api/v1/me/dashboards',
  createDashboard: vi.fn(() => Promise.reject(new Error('no'))),
  fetchMyDashboards: () => Promise.resolve({ data: [] }),
  updateDashboard: vi.fn(),
  addFlowPanel: vi.fn(),
  undoFlowPanel: vi.fn(),
  setDefaultDashboard: vi.fn(),
  setOrgDefaultDashboard: vi.fn(),
  setDashboardSchedule: vi.fn(),
  duplicateOrgDashboard: vi.fn(),
  deleteDashboard: vi.fn(),
}))
vi.mock('../api/widget-data', () => ({
  dashboardDataKey: (kind: string, id: string) => `${kind}:${id}`,
  refreshDashboard: vi.fn(),
  useDashboardData: () => ({ data: undefined, isLoading: false, mutate: vi.fn() }),
}))
// The editor itself has its own tests: here it only says whether it has changes.
vi.mock('next/dynamic', () => ({
  default: () =>
    function Editor({
      dashboard,
      onDirtyChange,
    }: {
      dashboard: Dashboard
      onDirtyChange?: (dirty: boolean) => void
    }) {
      return (
        <div>
          <p>Editing {dashboard.name}</p>
          <button onClick={() => onDirtyChange?.(true)}>change</button>
        </div>
      )
    },
}))

const dash = (id: string, name: string): Dashboard => ({
  id,
  name,
  is_default: id === 'd1',
  flow_panel_at: '2026-01-01T00:00:00Z',
  columns: 2,
  layout: [],
})

const switchTo = async (name: string) => {
  await userEvent.click(screen.getByTestId('dashboard-switcher'))
  await userEvent.click(await screen.findByRole('menuitem', { name }))
}

describe('leaving the editor from the dashboard page', () => {
  beforeEach(() => {
    window.localStorage.clear()
    api.mine = [dash('d1', 'First'), dash('d2', 'Second')]
    api.error = undefined
    api.revalidate.mockClear()
  })

  it('switching to another dashboard asks while something is unsaved', async () => {
    render(<DashboardHome />)
    await userEvent.click(screen.getByRole('button', { name: 'Customize' }))
    await userEvent.click(screen.getByRole('button', { name: 'change' }))
    await switchTo('Second')
    expect(await screen.findByText('Discard your changes?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Keep editing' }))
    expect(screen.getByText('Editing First')).toBeInTheDocument()
    expect(window.localStorage.getItem(DASHBOARD_CHOICE_KEY)).toBeNull()

    await switchTo('Second')
    await userEvent.click(await screen.findByRole('button', { name: 'Discard' }))
    await waitFor(() => expect(screen.queryByText('Editing First')).toBeNull())
    expect(window.localStorage.getItem(DASHBOARD_CHOICE_KEY)).toBe('personal:d2')
  })

  it('switches at once without changes', async () => {
    render(<DashboardHome />)
    await userEvent.click(screen.getByRole('button', { name: 'Customize' }))
    await switchTo('Second')
    expect(screen.queryByText('Discard your changes?')).toBeNull()
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Second')
  })

  it('stays on the dashboard being edited when it goes from the list meanwhile', async () => {
    const { rerender } = render(<DashboardHome />)
    await userEvent.click(screen.getByRole('button', { name: 'Customize' }))
    api.mine = [dash('d2', 'Second')]
    rerender(<DashboardHome />)
    expect(screen.getByText('Editing First')).toBeInTheDocument()
  })

  it('a failed read of the lists says so and offers Retry, never "no dashboards"', async () => {
    api.error = new Error('the server is down')
    render(<DashboardHome />)
    expect(await screen.findByText("Couldn't load your dashboards")).toBeInTheDocument()
    expect(screen.queryByText('You have no dashboards yet.')).toBeNull()
    expect(screen.queryByRole('link', { name: 'New dashboard' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(api.revalidate).toHaveBeenCalled()
  })
})
