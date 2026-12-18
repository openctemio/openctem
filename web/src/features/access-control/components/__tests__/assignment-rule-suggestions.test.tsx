/**
 * Creating a finding assignment rule starts from suggested conditions: Use
 * fills the name and the conditions, the person picks the team and creates
 * the rule.
 */
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), create: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/teams',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { slug: 'acme' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  useHasPermission: () => true,
  useCanMutate: () => true,
}))
vi.mock('@/features/access-control', async (orig) => ({
  ...(await orig<typeof import('@/features/access-control')>()),
  useAssignmentRules: () => ({
    assignmentRules: [],
    isLoading: false,
    isError: false,
    mutate: vi.fn(),
  }),
  useCreateAssignmentRule: () => ({ createAssignmentRule: api.create, isCreating: false }),
  useDeleteAssignmentRule: () => ({ deleteAssignmentRule: vi.fn(), isDeleting: false }),
  useGroups: () => ({ groups: [{ id: 'g1', name: 'Platform' }] }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { AssignmentRulesSection } = await import('../assignment-rules-section')

beforeEach(() => {
  api.get.mockReset()
  api.create.mockReset()
  api.get.mockResolvedValue({
    kind: 'assignment',
    suggestions: [
      {
        id: 'data.urgent',
        source: 'data',
        tighten: false,
        text: 'assignment.urgentData',
        params: { count: '7' },
        rule: {
          name: 'Critical and high findings',
          conditions: { finding_severity: ['critical', 'high'] },
        },
      },
    ],
  })
})

describe('AssignmentRulesSection suggestions', () => {
  it('Use fills the name and conditions; nothing is created until the person saves', async () => {
    const user = userEvent.setup()
    render(
      <AssignmentRulesSection
        frame={(actions, content) => (
          <div>
            {actions}
            {content}
          </div>
        )}
      />
    )
    await user.click(screen.getAllByRole('button', { name: /Create rule/ })[0])
    const dialog = await screen.findByRole('dialog')
    await user.click(
      await within(dialog).findByRole('button', {
        name: 'Use: Critical and high findings (7 open now) go to the team you pick',
      })
    )
    expect(api.create).not.toHaveBeenCalled()
    expect(within(dialog).getByLabelText('Name')).toHaveValue(
      'Critical and high findings (7 open now) go to the team you pick'
    )
    expect(within(dialog).getByRole('button', { name: 'critical' })).toHaveAttribute(
      'aria-pressed',
      'true'
    )
    expect(within(dialog).getByRole('button', { name: 'high' })).toHaveAttribute(
      'aria-pressed',
      'true'
    )
    expect(within(dialog).getByRole('button', { name: 'medium' })).toHaveAttribute(
      'aria-pressed',
      'false'
    )
  })
})
