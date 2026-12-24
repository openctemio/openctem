import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import WorkflowsPage from '../page'

// The delete mutation is keyed by the workflow id: record the id it was built
// with when it fired. Before the confirm, the page triggered it in the same
// tick it set the id, so the hook still had no key and nothing was deleted.
const deleteCalls = vi.hoisted(() => [] as string[])
const hookId = vi.hoisted(() => ({ current: '' }))
const triggerMock = vi.hoisted(() => vi.fn())
const putCalls = vi.hoisted(() => [] as string[])
const setParam = vi.hoisted(() => vi.fn())
const created = vi.hoisted(() => vi.fn())

vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/features/workflows/components/automation-workbench', () => ({
  AutomationWorkbench: () => null,
}))
vi.mock('@/features/workflows/components/automation-run-sheet', () => ({
  AutomationRunSheet: () => null,
  useRunStatusLabel: () => (s: string) => s,
}))
vi.mock('@/hooks/use-url-param', () => ({
  useUrlFilter: (k: string, fallback: string) => [fallback, (v: string) => setParam(k, v)],
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  useHasPermission: () => true,
}))
// The row menu follows the API's route gates; a test sets the routes it refuses.
const refused = vi.hoisted(() => ({ routes: [] as string[] }))
vi.mock('@/features/shared/hooks/use-route-gate', () => ({
  useRouteGate: (route: string) =>
    refused.routes.includes(route)
      ? { allowed: false, reason: 'You need the permission Change automations.' }
      : { allowed: true, reason: '' },
}))
vi.mock('@/lib/api/workflow-hooks', () => ({
  useWorkflows: () => ({
    data: {
      items: [
        {
          id: 'w1',
          tenant_id: 't1',
          name: 'Escalate criticals',
          is_active: true,
          total_runs: 0,
          successful_runs: 0,
          failed_runs: 0,
          created_at: '2026-10-01T00:00:00Z',
          updated_at: '2026-10-01T00:00:00Z',
          // A list answer carries no nodes, only the kinds of its graph.
          summary: {
            trigger_type: 'finding_created',
            step_count: 3,
            steps: [
              { node_type: 'condition' },
              { node_type: 'action', kind: 'assign_user' },
              { node_type: 'notification', kind: 'slack' },
            ],
          },
        },
        {
          id: 'w2',
          tenant_id: 't1',
          name: 'Empty one',
          is_active: false,
          total_runs: 0,
          successful_runs: 0,
          failed_runs: 0,
          created_at: '2026-10-01T00:00:00Z',
          updated_at: '2026-10-01T00:00:00Z',
          summary: { step_count: 0, steps: [] },
        },
        {
          id: 'w3',
          tenant_id: 't1',
          name: 'Running with edits',
          is_active: true,
          mode: 'live',
          draft_changed: true,
          total_runs: 0,
          successful_runs: 0,
          failed_runs: 0,
          created_at: '2026-10-01T00:00:00Z',
          updated_at: '2026-10-01T00:00:00Z',
          // The kinds of the published version, the one that runs.
          summary: {
            trigger_type: 'manual',
            step_count: 1,
            steps: [{ node_type: 'action', kind: 'add_tags' }],
          },
        },
      ],
      total: 3,
    },
    isLoading: false,
    error: undefined,
  }),
  useWorkflowRuns: () => ({ data: { items: [], total: 0 }, isLoading: false }),
  useTriggerWorkflow: () => ({ trigger: triggerMock, isMutating: false }),
  useCreateWorkflow: () => ({ trigger: created, isMutating: false }),
  useDeleteWorkflow: (id: string) => {
    hookId.current = id
    return {
      trigger: () => {
        deleteCalls.push(id)
        return id ? Promise.resolve() : Promise.reject(new Error('missing key'))
      },
      isMutating: false,
    }
  },
  invalidateWorkflowsCache: vi.fn(),
  invalidateWorkflowRunsCache: vi.fn(),
}))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  csrfFetch: (url: string, init: { body: string }) => {
    putCalls.push(`${url} ${init.body}`)
    return Promise.resolve({ ok: true })
  },
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe('Automations list', () => {
  it('marks a running automation whose draft differs, and shows the steps that run', () => {
    render(<WorkflowsPage />)
    const row = screen.getByText('Running with edits').closest('tr') as HTMLElement
    expect(within(row).getByText('Unpublished changes')).toBeInTheDocument()
    expect(within(row).getByText('Add tags')).toBeInTheDocument()
    const other = screen.getByText('Escalate criticals').closest('tr') as HTMLElement
    expect(within(other).queryByText('Unpublished changes')).toBeNull()
  })

  it('shows the real trigger and the steps from the list answer', () => {
    render(<WorkflowsPage />)
    const row = screen.getByText('Escalate criticals').closest('tr') as HTMLElement
    expect(within(row).getByText('Finding created')).toBeInTheDocument()
    expect(within(row).queryByText('No trigger configured')).toBeNull()
    for (const step of ['Condition', 'Assign user', 'Slack']) {
      expect(within(row).getByText(step)).toBeInTheDocument()
    }
  })

  it('says no trigger only for an automation that has none', () => {
    render(<WorkflowsPage />)
    const row = screen.getByText('Empty one').closest('tr') as HTMLElement
    expect(within(row).getByText('No trigger configured')).toBeInTheDocument()
  })
})
