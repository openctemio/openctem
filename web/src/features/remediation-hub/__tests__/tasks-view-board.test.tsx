/**
 * The board draws the columns its view can hold, says when it shows only the
 * first tasks, and is not offered on a phone.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({ search: '', total: 0, phone: false }))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/remediation/tasks',
  useSearchParams: () => new URLSearchParams(state.search),
}))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => state.phone }))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => false }),
}))
vi.mock('../api/use-remediation-hub', async (orig) => ({
  ...(await orig<object>()),
  useTasks: () => ({
    data: { data: [], total: state.total, page: 1, per_page: 100 },
    isLoading: false,
    mutate: vi.fn(),
  }),
  useRevalidateHub: () => vi.fn(),
}))
vi.mock('../api/use-owner-names', () => ({
  useOwnerNames: () => ({}),
}))
vi.mock('@/features/remediation/api/use-remediation-campaigns', () => ({
  useRemediationCampaign: () => ({ data: undefined, isLoading: false }),
}))
vi.mock('@/features/shared/components/from-link', () => ({
  FromLink: () => null,
  useContextName: () => ({ name: undefined, loading: false }),
}))
vi.mock('../components/task-sheet', () => ({ TaskSheet: () => null }))

import { TasksView } from '../components/tasks-view'

const column = (name: string) => screen.queryByRole('region', { name })

describe('TasksView board', () => {
  beforeEach(() => {
    state.search = 'layout=board'
    state.total = 3
    state.phone = false
  })

  it('draws no column the open view cannot hold', () => {
    render(<TasksView />)
    expect(column('Open')).toBeInTheDocument()
    expect(column('Done')).not.toBeInTheDocument()
    expect(column('On hold')).not.toBeInTheDocument()
  })

  it('draws every column on the All view', () => {
    state.search = 'layout=board&view=all'
    render(<TasksView />)
    expect(column('Done')).toBeInTheDocument()
    expect(column('On hold')).toBeInTheDocument()
  })

  it('says when it shows only the first tasks', () => {
    state.total = 335
    render(<TasksView />)
    expect(screen.getByText(/of 335\. Filter to see the rest/)).toBeInTheDocument()
  })

  it('gives a phone the list, with no board to switch to', () => {
    state.phone = true
    render(<TasksView />)
    expect(screen.queryByTestId('task-board')).not.toBeInTheDocument()
    expect(screen.queryByText('Board')).not.toBeInTheDocument()
  })
})
