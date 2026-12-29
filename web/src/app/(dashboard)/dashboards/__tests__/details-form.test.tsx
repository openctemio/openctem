import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ApiClientError } from '@/lib/api/error-handler'

import DashboardsPage from '../page'

const nav = vi.hoisted(() => ({ push: vi.fn(), search: '' }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: nav.push }),
  useSearchParams: () => new URLSearchParams(nav.search),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
const stored = {
  id: 'd1',
  name: 'My dashboard',
  columns: 2,
  layout: [{ widget_type: 'kpi', x: 0, y: 0, w: 6, h: 1 }],
  is_default: false,
  description: '',
  revision: 'r1',
}
const api = vi.hoisted(() => ({
  create: vi.fn(),
  update: vi.fn(),
  one: {} as Record<string, unknown>,
}))
vi.mock('@/features/dashboards/api/use-dashboards-api', () => ({
  useMyDashboards: () => ({ data: { data: [stored] }, isLoading: false, mutate: vi.fn() }),
  useMyDashboard: () => ({ isLoading: false, isValidating: false, mutate: vi.fn(), ...api.one }),
  useOrgDashboard: () => ({ isLoading: false, isValidating: false, mutate: vi.fn(), ...api.one }),
  useRevalidateDashboards: () => () => Promise.resolve(),
  useRevalidateAllDashboards: () => () => Promise.resolve(),
  fetchMyDashboards: () => Promise.resolve({ data: [stored] }),
  createDashboard: api.create,
  updateDashboard: api.update,
  updateOrgDashboard: vi.fn(),
  deleteDashboard: vi.fn(),
  setDefaultDashboard: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/features/dashboards/api/widget-spec', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/dashboards/api/widget-spec')>()),
  useWidgetCatalog: () => ({ data: undefined }),
}))

const nameField = () => screen.findByLabelText(/Name/)

describe('The details form of a dashboard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    nav.search = ''
    api.one = { data: stored }
    api.create.mockResolvedValue({ ...stored, id: 'new' })
    api.update.mockResolvedValue(stored)
    window.localStorage.clear()
  })

  it('New dashboard stores nothing until it is saved', async () => {
    const { unmount } = render(<DashboardsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'New dashboard' }))
    expect(api.create).not.toHaveBeenCalled()
    expect(nav.push).toHaveBeenCalledWith('/dashboards?new=1')
    unmount()

    nav.search = 'new=1'
    render(<DashboardsPage />)
    expect(screen.getByRole('heading', { name: 'New dashboard' })).toBeInTheDocument()
    // A free name is offered.
    expect(await nameField()).toHaveValue('My dashboard 2')
    await userEvent.clear(await nameField())
    await userEvent.type(await nameField(), 'Weekly')
    // Back asks before the typed name is dropped, and leaves nothing stored.
    await userEvent.click(screen.getByRole('button', { name: 'Back' }))
    expect(await screen.findByText('Discard your changes?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Keep editing' }))
    expect(await nameField()).toHaveValue('Weekly')
    expect(api.create).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Save and open' }))
    await waitFor(() => expect(nav.push).toHaveBeenLastCalledWith('/'))
    expect(api.create).toHaveBeenCalledWith(
      expect.objectContaining({ name: 'Weekly', layout: [], columns: 2 })
    )
    expect(window.localStorage.getItem('openctem:dashboard-choice')).toBe('personal:new')
  })

  it.each([
    ['a wrong address', 400],
    ['a deleted dashboard', 404],
  ])('%s says it is not there, with a way back', async (_, status) => {
    nav.search = 'edit=gone'
    api.one = { error: new ApiClientError('invalid dashboard id', 'X', status) }
    render(<DashboardsPage />)
    expect(screen.getByText("Couldn't find this dashboard")).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Back' }))
    expect(nav.push).toHaveBeenCalledWith('/dashboards')
  })

  it('a failed read offers Retry, a refused one says so', () => {
    nav.search = 'edit=d1'
    const retry = vi.fn()
    api.one = { error: new ApiClientError('boom', 'INTERNAL_ERROR', 500), mutate: retry }
    const { unmount } = render(<DashboardsPage />)
    screen.getByRole('button', { name: 'Retry' }).click()
    expect(retry).toHaveBeenCalled()
    unmount()
    nav.search = 'edit=o1&kind=organization'
    api.one = { error: new ApiClientError('no', 'FORBIDDEN', 403) }
    render(<DashboardsPage />)
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Back' })).toBeInTheDocument()
  })

  it('waits for the fresh copy instead of starting from an old one', () => {
    nav.search = 'edit=d1'
    api.one = { data: { ...stored, name: 'Old name' }, isValidating: true }
    const { rerender } = render(<DashboardsPage />)
    expect(screen.queryByDisplayValue('Old name')).toBeNull()
    api.one = { data: stored }
    rerender(<DashboardsPage />)
    expect(screen.getByDisplayValue('My dashboard')).toBeInTheDocument()
  })

  it('a dashboard saved elsewhere meanwhile is not replaced silently', async () => {
    nav.search = 'edit=d1'
    api.update.mockRejectedValue(new ApiClientError('no', 'DASHBOARD_CHANGED', 409))
    render(<DashboardsPage />)
    await userEvent.type(await nameField(), ' X')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(api.update).toHaveBeenCalledWith(
      'd1',
      expect.objectContaining({ expected_revision: 'r1' })
    )
    expect(await screen.findByText('This dashboard has a newer version')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Save mine as a copy' }))
    await waitFor(() =>
      expect(window.localStorage.getItem('openctem:dashboard-choice')).toBe('personal:new')
    )
    expect(api.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'My dashboard X' }))
  })
})
