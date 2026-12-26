import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { toast } from 'sonner'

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
  useWorkflow: () => ({ data: undefined }),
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
        },
        {
          id: 'w2',
          tenant_id: 't1',
          name: 'Idle flow',
          is_active: false,
          total_runs: 0,
          successful_runs: 0,
          failed_runs: 0,
          created_at: '2026-10-01T00:00:00Z',
          updated_at: '2026-10-01T00:00:00Z',
        },
      ],
      total: 2,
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

describe('Automations create', () => {
  it('opens the builder on the new automation after Create', async () => {
    created.mockResolvedValue({
      id: 'w9',
      tenant_id: 't1',
      name: 'Fresh one',
      is_active: false,
      total_runs: 0,
      successful_runs: 0,
      failed_runs: 0,
      created_at: '2026-10-01T00:00:00Z',
      updated_at: '2026-10-01T00:00:00Z',
      nodes: [
        {
          id: 'n1',
          node_key: 'trigger_1',
          node_type: 'trigger',
          name: 'Manual Trigger',
          ui_position: { x: 250, y: 50 },
          config: { trigger_type: 'manual' },
        },
      ],
      edges: [],
    })
    render(<WorkflowsPage />)
    await userEvent.click(screen.getAllByRole('button', { name: /New workflow/ })[0])
    const dialog = await screen.findByRole('dialog')
    await userEvent.type(within(dialog).getByLabelText(/Name/), 'Fresh one')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create workflow' }))
    await waitFor(() => expect(created).toHaveBeenCalled())
    await waitFor(() => expect(setParam).toHaveBeenCalledWith('tab', 'builder'))
  })

  it('says so when the automation exists but the builder cannot open it', async () => {
    vi.mocked(toast.error).mockClear()
    // A graph the builder cannot read (a step without a position).
    created.mockResolvedValue({
      id: 'w10',
      tenant_id: 't1',
      name: 'Odd one',
      is_active: false,
      total_runs: 0,
      successful_runs: 0,
      failed_runs: 0,
      created_at: '2026-10-01T00:00:00Z',
      updated_at: '2026-10-01T00:00:00Z',
      nodes: [{ id: 'n1', node_key: 'trigger_1', node_type: 'trigger', name: 'T', config: {} }],
      edges: [],
    })
    render(<WorkflowsPage />)
    await userEvent.click(screen.getAllByRole('button', { name: /New workflow/ })[0])
    const dialog = await screen.findByRole('dialog')
    await userEvent.type(within(dialog).getByLabelText(/Name/), 'Odd one')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create workflow' }))
    await waitFor(() => expect(toast.error).toHaveBeenCalled())
    const shown = String(vi.mocked(toast.error).mock.calls.at(-1)![0])
    expect(shown).not.toMatch(/Could not create/)
    expect(shown).toMatch(/created/i)
  })
})
