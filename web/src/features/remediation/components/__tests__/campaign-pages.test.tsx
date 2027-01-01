/**
 * The campaign detail on the task-program contract (the list is the shared
 * Campaigns page, features/campaigns): status labels
 * from the one registry (a draft reads "Draft"), overdue as text, hidden tasks
 * as a count, a named findings progress bar, the buttons each status allows,
 * and the read-only state when the caller may not change the campaign.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { campaign, ownerNames } from './campaign-fixtures'
import type { RemediationCampaign } from '../../api/use-remediation-campaigns'

const state = vi.hoisted(() => ({
  perms: new Set<string>(['findings:remediation:read', 'findings:remediation:write']),
  list: [] as unknown[],
  counts: undefined as Record<string, number> | undefined,
  detail: undefined as unknown,
  tasks: [] as unknown[],
  tasksError: undefined as unknown,
  retryTasks: vi.fn(),
  setStatus: vi.fn(),
  push: vi.fn(),
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: state.push, replace: vi.fn() }),
  usePathname: () => '/remediation/campaigns',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => state.perms.has(p) }),
}))
vi.mock('@/features/remediation-hub/api/use-owner-names', () => ({
  useOwnerNames: () => ownerNames,
}))
vi.mock('@/features/remediation-hub/components/hub-page', () => ({
  // The frame draws the section title ("Remediation") on every tab.
  HubPage: ({
    description,
    actions,
    children,
  }: {
    description: string
    actions?: React.ReactNode
    children: React.ReactNode
  }) => (
    <main>
      <h1>Remediation</h1>
      <p>{description}</p>
      {actions}
      {children}
    </main>
  ),
}))
vi.mock('@/features/remediation-hub/api/use-remediation-hub', () => ({
  useTasks: () => ({
    data: state.tasksError
      ? undefined
      : { data: state.tasks, total: state.tasks.length, page: 1, per_page: 25 },
    error: state.tasksError,
    isLoading: false,
    mutate: state.retryTasks,
  }),
  useRevalidateHub: () => vi.fn(),
}))
vi.mock('../../api/use-remediation-campaigns', async (orig) => ({
  ...(await orig<typeof import('../../api/use-remediation-campaigns')>()),
  useRemediationCampaigns: () => ({
    data: { data: state.list, total: state.list.length, page: 1, per_page: 25 },
    isLoading: false,
    mutate: vi.fn(),
  }),
  useCampaignStatusCounts: () => state.counts,
  useRemediationCampaign: () => ({ data: state.detail, isLoading: false, mutate: vi.fn() }),
  useRevalidateCampaigns: () => vi.fn(),
  useCreateCampaignTicket: () => ({ trigger: vi.fn(), isMutating: false }),
  campaignApi: {
    setStatus: state.setStatus,
    update: vi.fn(),
    create: vi.fn(),
    addTasks: vi.fn(),
    removeTask: vi.fn(),
    remove: vi.fn(),
  },
}))

import { CampaignDetail } from '../campaign-detail'
import { useBreadcrumbTitles } from '@/components/layout/breadcrumb-title'

beforeEach(() => {
  state.perms = new Set(['findings:remediation:read', 'findings:remediation:write'])
  state.list = []
  state.counts = undefined
  state.detail = undefined
  state.tasks = []
  state.tasksError = undefined
  state.setStatus.mockReset()
})

function renderDetail(c: RemediationCampaign) {
  state.detail = c
  return render(<CampaignDetail campaignId={c.id} />)
}

describe('CampaignDetail', () => {
  it('says a task list that could not be read, with a retry, never that there are none', () => {
    state.tasksError = new Error('500')
    renderDetail(campaign())
    expect(screen.getByText(/the campaign's tasks/)).toBeInTheDocument()
    expect(screen.queryByText('This campaign has no tasks yet')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Add tasks/ })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /try again|retry/i }))
    expect(state.retryTasks).toHaveBeenCalled()
  })

  it('starts a draft with the version it read', async () => {
    state.setStatus.mockResolvedValue(campaign())
    renderDetail(campaign({ status: 'draft' }))
    fireEvent.click(screen.getByRole('button', { name: 'Start' }))
    await waitFor(() =>
      expect(state.setStatus).toHaveBeenCalledWith('c-1', { status: 'active', version: 3 })
    )
  })

  it('disables Complete while tasks are still open, with the reason', () => {
    renderDetail(campaign())
    expect(screen.getByRole('button', { name: 'Complete' })).toBeDisabled()
    expect(screen.queryByRole('button', { name: 'Start' })).not.toBeInTheDocument()
  })

  it('completes an active campaign with no live task', async () => {
    state.setStatus.mockResolvedValue(campaign({ status: 'completed' }))
    renderDetail(campaign({ summary: { ...campaign().summary, live_tasks: 0 } }))
    fireEvent.click(screen.getByRole('button', { name: 'Complete' }))
    await waitFor(() =>
      expect(state.setStatus).toHaveBeenCalledWith('c-1', { status: 'completed', version: 3 })
    )
  })

  it('rounds the share of closed findings', () => {
    renderDetail(
      campaign({
        summary: {
          ...campaign().summary,
          findings: 55,
          closed_findings: 17,
          progress: (17 / 55) * 100,
        },
      })
    )
    expect(screen.getByText(/17 of 55 findings closed \(31%\)/)).toBeInTheDocument()
  })

  it('reopens a completed campaign', () => {
    renderDetail(campaign({ status: 'completed' }))
    expect(screen.getByRole('button', { name: 'Reopen' })).toBeInTheDocument()
    expect(screen.getAllByText('Completed').length).toBeGreaterThan(0)
  })

  it('is read-only when the caller may not change it', () => {
    renderDetail(campaign({ can_edit: false }))
    expect(screen.getByTestId('campaign-read-only')).toHaveTextContent(
      'outside your data scope, so you can view it but not change it'
    )
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'More actions' })).not.toBeInTheDocument()
  })

  it('shows no write action without findings:remediation:write', () => {
    state.perms.delete('findings:remediation:write')
    renderDetail(campaign())
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument()
    expect(screen.queryByTestId('campaign-read-only')).not.toBeInTheDocument()
  })

  it('counts tasks outside the data scope without listing them', () => {
    renderDetail(campaign({ summary: { ...campaign().summary, hidden_tasks: 2 } }))
    expect(screen.getByTestId('campaign-hidden-tasks')).toHaveTextContent(
      '2 tasks of this campaign are outside your data scope and are not listed.'
    )
  })

  it('names the archived tasks the task list also shows', () => {
    renderDetail(campaign({ summary: { ...campaign().summary, archived_tasks: 2 } }))
    expect(screen.getByTestId('campaign-archived-tasks')).toHaveTextContent('2 archived')
  })

  it('shows the empty state with "Add tasks" when it has no task', () => {
    renderDetail(campaign({ summary: { ...campaign().summary, tasks: 0, live_tasks: 0 } }))
    expect(screen.getByText('This campaign has no tasks yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add tasks' })).toBeInTheDocument()
  })

  it('lists its tasks with their state from the registry and a remove action', () => {
    state.tasks = [
      {
        id: 't-1',
        title: 'Upgrade openssl',
        state: 'verifying',
        version: 1,
        counts: {
          total: 4,
          verified: 1,
          closed: 2,
          fix_applied: 1,
          open: 1,
          in_progress: 0,
          related: 0,
          risk_points: 3,
        },
      },
    ]
    renderDetail(campaign())
    const list = screen.getByRole('table')
    expect(within(list).getByText('Upgrade openssl')).toBeInTheDocument()
    expect(within(list).getByText('Verifying')).toBeInTheDocument()
    expect(
      within(list).getByRole('button', { name: 'Actions for Upgrade openssl' })
    ).toBeInTheDocument()
  })

  it('names itself in the breadcrumb', () => {
    renderDetail(campaign({ name: 'Network segmentation' }))
    render(<CrumbProbe />)
    expect(screen.getByTestId('crumb')).toHaveTextContent('Network segmentation')
  })
})

function CrumbProbe() {
  const titles = useBreadcrumbTitles()
  return <span data-testid="crumb">{titles.get('/remediation/campaigns')}</span>
}
