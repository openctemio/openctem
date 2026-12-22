import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { NotAffectedDialog } from '../components/not-affected-dialog'
import {
  AlertActions,
  OutOfScopeHint,
  pickPrimary,
  scanCandidates,
  type AlertAction,
} from '../components/alert-actions'
import {
  plannedDeadline,
  splitTaskable,
  type AlertState,
  type RecommendedAction,
  type ResponsePlan,
  type ResponseResult,
} from '../types'
import { asset, detail } from './fixtures'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
// The mocked member holds every permission; the API is the authority.
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  useHasPermission: () => true,
}))
const mobile = vi.hoisted(() => ({ phone: false }))
vi.mock('@/hooks/use-mobile', () => ({
  useIsMobile: () => mobile.phone,
  useIsWide: () => !mobile.phone,
}))

const wrap = (ui: React.ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

beforeEach(() => {
  api.post.mockReset()
  mobile.phone = false
})

describe('NotAffectedDialog', () => {
  it('needs a reason before it confirms, and explains the suppression', async () => {
    const onConfirm = vi.fn()
    render(
      <NotAffectedDialog
        open
        onOpenChange={() => {}}
        vulnId="CVE-2026-1000"
        onConfirm={onConfirm}
      />
    )
    expect(screen.getByText(/180 days/)).toBeInTheDocument()
    const confirm = screen.getByRole('button', { name: 'Mark not affected' })
    expect(confirm).toBeDisabled()
    await userEvent.type(screen.getByLabelText(/Note/), 'checked on host')
    expect(confirm).toBeDisabled()
    await userEvent.click(screen.getByLabelText('The affected feature is not used'))
    expect(confirm).toBeEnabled()
    await userEvent.click(confirm)
    expect(onConfirm).toHaveBeenCalledWith('feature_not_used', 'checked on host')
  })

  it('limits the note to 500 characters', () => {
    render(<NotAffectedDialog open onOpenChange={() => {}} vulnId="x" onConfirm={() => {}} />)
    expect(screen.getByLabelText(/Note/)).toHaveAttribute('maxlength', '500')
  })
})

describe('AlertActions', () => {
  it('sends the chosen reason and note with the state change', async () => {
    api.post.mockResolvedValue(detail({ state: 'not_affected' }))
    wrap(<AlertActions alert={detail()} />)
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Mark not affected' }))
    await userEvent.click(screen.getByLabelText('The match is the wrong product'))
    await userEvent.click(screen.getAllByRole('button', { name: 'Mark not affected' }).at(-1)!)
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/emerging-threats/a1/state', {
        state: 'not_affected',
        reason: 'wrong_product',
      })
    )
  })

  it('hides Mark not affected when the alert reaches outside the scope, and says why', async () => {
    const alert = detail({ can_suppress: false })
    wrap(
      <>
        <AlertActions alert={alert} />
        <OutOfScopeHint alert={alert} />
      </>
    )
    expect(screen.queryByRole('button', { name: 'Mark not affected' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    expect(screen.queryByRole('menuitem', { name: 'Mark not affected' })).toBeNull()
    expect(screen.getByText(/outside your scope/)).toBeInTheDocument()
  })

  it('acknowledges', async () => {
    api.post.mockResolvedValue(detail({ state: 'acknowledged' }))
    wrap(<AlertActions alert={detail()} />)
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Acknowledge' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/emerging-threats/a1/state', {
        state: 'acknowledged',
      })
    )
  })

  it('picks the main action from the state and the recommendation', () => {
    const acts = (...ids: AlertAction['id'][]): AlertAction[] =>
      ids.map((id) => ({ id, label: id, run: () => {} }))
    const all = acts('acknowledge', 'remediating', 'not-affected', 'task', 'scan')
    const pick = (state: AlertState, rec: RecommendedAction, list = all) =>
      pickPrimary({ state, recommended_action: rec }, list)?.id ?? null
    expect(pick('new', 'patch_now')).toBe('task')
    // The version is not certain: check it first.
    expect(pick('new', 'confirm')).toBe('scan')
    // Nothing to plan: the next state move.
    const noTask = all.map((a) => (a.id === 'task' ? { ...a, disabledReason: 'none' } : a))
    expect(pick('new', 'patch_now', noTask)).toBe('acknowledge')
    expect(pick('acknowledged', 'patch_now', noTask)).toBe('remediating')
    // Remediating: scan again to check the fix.
    expect(pick('remediating', 'patch_now', acts('not-affected', 'reopen', 'scan'))).toBe('scan')
    // Closed: no main action, Reopen stays in the menu.
    expect(pick('resolved', 'patch_now', acts('reopen'))).toBeNull()
    // A CVE its source rejected: nothing to fix, so no task as the main action.
    expect(pick('new', 'no_action')).toBeNull()
  })

  it.each([
    ['a phone', true],
    ['a wide screen', false],
  ])(
    'keeps one main action on %s: the state moves and the scan are in More actions',
    async (_, phone) => {
      mobile.phone = phone
      wrap(<AlertActions alert={detail()} />)
      expect(screen.getByRole('button', { name: /Start response/ })).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Acknowledge' })).toBeNull()
      expect(screen.queryByRole('button', { name: /Scan affected/ })).toBeNull()
      expect(screen.queryByRole('button', { name: 'Mark not affected' })).toBeNull()
      await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
      expect(await screen.findByRole('menuitem', { name: 'Acknowledge' })).toBeInTheDocument()
      expect(screen.getByRole('menuitem', { name: 'Mark not affected' })).toBeInTheDocument()
    }
  )
})

describe('start response', () => {
  const mixed = detail({
    assets: [
      asset({ asset_id: 'e1', finding_id: 'f-open' }),
      asset({ asset_id: 'e2', finding_id: 'f-prog', finding_status: 'in_progress' }),
      asset({ asset_id: 'x1', finding_id: 'f-intask', task_id: 't9' }),
      asset({ asset_id: 'x2', finding_id: 'f-resolved', finding_status: 'resolved' }),
      asset({ asset_id: 'x3', finding_id: '', tier: 'possible' }),
    ],
  })
  const campaignPlan: ResponsePlan = {
    mode: 'campaign',
    campaign_name: 'CVE-2026-1000 response',
    due_date: '2099-01-20',
    tasks: [
      {
        owner_kind: 'group',
        owner_id: 'g1',
        owner_name: 'Payments',
        title: 'x',
        findings: 3,
        sla_deadline: '2099-01-05T10:00:00Z',
      },
      { owner_kind: 'group', owner_id: 'g2', owner_name: 'Web team', title: 'x', findings: 1 },
      { owner_kind: 'none', owner_name: '', title: 'x', findings: 2 },
    ],
    skipped: [{ finding_id: 'f-intask', asset_name: 'web-02', task_id: 't9' }],
    has_p0: false,
    auto_join: true,
  }
  const open = async (alert = mixed) => {
    wrap(<AlertActions alert={alert} />)
    await userEvent.click(screen.getByRole('button', { name: /Start response/ }))
  }

  beforeEach(() => {
    api.get.mockReset()
  })

  it('splits eligible findings from the ones already in a task', () => {
    const { eligible, alreadyInTask } = splitTaskable(mixed.assets)
    expect(eligible.map((a) => a.finding_id)).toEqual(['f-open', 'f-prog'])
    expect(alreadyInTask.map((a) => a.finding_id)).toEqual(['f-intask'])
  })

  it('caps each task deadline at the due date', () => {
    expect(plannedDeadline('2099-01-05T10:00:00Z', '2099-01-20')).toBe('2099-01-05')
    expect(plannedDeadline('2099-02-05T10:00:00Z', '2099-01-20')).toBe('2099-01-20')
    expect(plannedDeadline(undefined, '2099-01-20')).toBe('2099-01-20')
  })

  it('previews one task per owner with a No owner row, then starts the campaign with the due date', async () => {
    api.get.mockResolvedValue(campaignPlan)
    api.post.mockResolvedValue({
      mode: 'campaign',
      campaign_id: 'c-7',
      campaign_name: 'CVE-2026-1000 response',
      tasks: [
        { id: 't1', title: 'a', owner_name: 'Payments', findings: 3 },
        { id: 't2', title: 'b', owner_name: 'Web team', findings: 1 },
        { id: 't3', title: 'c', owner_name: '', findings: 2 },
      ],
      failed: [],
      skipped: [],
      auto_join: true,
      already_existed: false,
    } satisfies ResponseResult)
    await open()
    expect(await screen.findByText('Payments')).toBeInTheDocument()
    expect(screen.getByText('Web team')).toBeInTheDocument()
    expect(screen.getByText('No owner')).toBeInTheDocument()
    expect(screen.getByText(/3 tasks in one campaign/)).toBeInTheDocument()
    expect(screen.getByText(/1 finding is already in another task/)).toBeInTheDocument()
    expect(screen.getByText(/New matches join/)).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledWith('/api/v1/emerging-threats/a1/response')

    const due = screen.getByLabelText('Due date')
    expect(due).toHaveValue('2099-01-20')
    fireEvent.change(due, { target: { value: '2099-01-15' } })
    await userEvent.click(screen.getByRole('button', { name: 'Create 3 tasks' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/emerging-threats/a1/response', {
        due_date: '2099-01-15',
      })
    )
    const link = await screen.findByRole('link', { name: 'Open the campaign' })
    expect(link).toHaveAttribute('href', '/remediation/campaigns/c-7')
  })

  it('makes a single task when one owner has every finding', async () => {
    api.get.mockResolvedValue({
      ...campaignPlan,
      mode: 'task',
      campaign_name: undefined,
      tasks: [campaignPlan.tasks[0]],
      skipped: [],
    })
    api.post.mockResolvedValue({
      mode: 'task',
      tasks: [{ id: 'task-42', title: 'a', owner_name: 'Payments', findings: 3 }],
      failed: [],
      skipped: [],
      auto_join: true,
      already_existed: false,
    } satisfies ResponseResult)
    await open()
    expect(await screen.findByText(/One task for one owner/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Create 1 task' }))
    const link = await screen.findByRole('link', { name: 'Open the task' })
    expect(link).toHaveAttribute('href', '/remediation/tasks/task-42')
  })

  it('shows the existing response instead of starting another', async () => {
    api.get.mockResolvedValue({
      ...campaignPlan,
      tasks: [],
      skipped: [],
      existing: {
        mode: 'campaign',
        campaign_id: 'c-1',
        campaign_name: 'x',
        created_at: '2026-12-01T00:00:00Z',
      },
    })
    await open()
    expect(await screen.findByText(/already has a response/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open the campaign' })).toHaveAttribute(
      'href',
      '/remediation/campaigns/c-1'
    )
    expect(screen.queryByRole('button', { name: /Create \d/ })).toBeNull()
    expect(api.post).not.toHaveBeenCalled()
  })

  it('shows the API message when the start is refused', async () => {
    api.get.mockResolvedValue(campaignPlan)
    api.post.mockRejectedValue(
      Object.assign(new Error('a response for this alert is being started'), { statusCode: 409 })
    )
    await open()
    await userEvent.click(await screen.findByRole('button', { name: 'Create 3 tasks' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('being started')
  })

  it('is not drawn as a dead button when there is nothing to add', () => {
    wrap(
      <AlertActions
        alert={detail({ assets: [asset({ task_id: 't1' }), asset({ finding_id: '' })] })}
      />
    )
    expect(screen.queryByRole('button', { name: /Start response/ })).not.toBeInTheDocument()
    expect(api.post).not.toHaveBeenCalled()
  })
})

describe('scan affected assets', () => {
  it('offers only domains, subdomains and IP addresses, once each', () => {
    const d = detail({
      assets: [
        asset({ asset_id: 'd1', asset_name: 'www.example.com', asset_type: 'domain' }),
        asset({
          asset_id: 'd1',
          asset_name: 'www.example.com',
          asset_type: 'domain',
          product: 'other',
        }),
        asset({ asset_id: 'i1', asset_name: '192.0.2.1', asset_type: 'ip_address' }),
        asset({ asset_id: 'r1', asset_name: 'org/repo', asset_type: 'repository' }),
      ],
    })
    expect(scanCandidates(d).map((c) => c.id)).toEqual(['d1', 'i1'])
  })

  it('leaves out the scan button when nothing can be scanned (no greyed button)', () => {
    wrap(<AlertActions alert={detail({ assets: [asset({ asset_type: 'host' })] })} />)
    expect(screen.queryByRole('button', { name: /Scan affected assets/ })).toBeNull()
  })
})
