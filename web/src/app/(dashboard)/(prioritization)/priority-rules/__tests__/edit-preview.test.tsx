/**
 * An edit of a rule in force is a draft: the preview comes first
 * (server/docs/specs/priority-rule-edit-preview.md).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'

import PriorityRulesPage from '../page'

vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/priority-rules',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  useHasPermission: () => true,
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
}))
vi.mock('@/features/sla/api/use-sla-policies-api', () => ({
  useEffectiveSlaPolicy: () => ({ data: undefined }),
}))
const api = vi.hoisted(() => ({ post: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: vi.fn(), post: api.post, put: api.put, del: vi.fn() }))
const rules = [
  {
    id: 'r1',
    name: 'KEV first',
    description: '',
    priority_class: 'P0',
    conditions: [{ field: 'is_in_kev', operator: 'eq', value: true }],
    is_active: true,
    evaluation_order: 50,
  },
]
vi.mock('swr', () => ({
  default: () => ({ data: { data: rules }, error: undefined, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const PREVIEW = {
  evaluated: 381,
  open_findings: 381,
  matched: 43,
  floored: 0,
  capped: false,
  cap: 5000,
  sample: [],
  would_be_distribution: { P1: 43 },
}

beforeEach(() => {
  api.post.mockReset()
  api.put.mockReset()
  api.post.mockImplementation((url: string) =>
    Promise.resolve(url.endsWith('/dry-run') ? PREVIEW : { id: 'r1' })
  )
})

beforeEach(() => {
  rules[0]!.is_active = true
  api.put.mockResolvedValue(undefined)
})

async function edit(user: ReturnType<typeof userEvent.setup>) {
  render(<PriorityRulesPage />)
  await user.click(screen.getByRole('button', { name: 'Actions for KEV first' }))
  await user.click(await screen.findByRole('menuitem', { name: 'Edit' }))
  return screen.findByRole('dialog', { name: 'Edit priority rule' })
}
const order = (form: HTMLElement) => within(form).getByLabelText('Rule order')
const update = (form: HTMLElement) => within(form).getByRole('button', { name: 'Update' })

describe('Edit an active priority rule: preview first', () => {
  it('shows what the edit changes and stores nothing before Apply changes', async () => {
    const user = userEvent.setup()
    const form = await edit(user)
    await user.clear(order(form))
    await user.type(order(form), '70')
    await user.click(update(form))
    const preview = await screen.findByRole('dialog', { name: /Test run: KEV first/ })
    expect(preview).toHaveTextContent('the saved rule stays in force')
    expect(api.put).not.toHaveBeenCalled()
    expect(api.post).toHaveBeenCalledWith(
      '/api/v1/priority-rules/dry-run',
      expect.objectContaining({ rule_id: 'r1', evaluation_order: 70 })
    )
    // Switching the rule off is not what the person asked for.
    expect(within(preview).queryByRole('button', { name: 'Save as inactive' })).toBeNull()
    await user.click(within(preview).getByRole('button', { name: 'Apply changes' }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/priority-rules/r1',
        expect.objectContaining({ evaluation_order: 70, is_active: true })
      )
    )
  })

  it('goes back to the form with the typed text', async () => {
    const user = userEvent.setup()
    const form = await edit(user)
    await user.clear(order(form))
    await user.type(order(form), '70')
    await user.click(update(form))
    await user.click(await screen.findByRole('button', { name: 'Back to the rule' }))
    expect(order(await screen.findByRole('dialog', { name: 'Edit priority rule' }))).toHaveValue(70)
    expect(api.put).not.toHaveBeenCalled()
  })

  it('saves a new name directly: no finding moves', async () => {
    const user = userEvent.setup()
    const form = await edit(user)
    await user.type(within(form).getByLabelText('Name *'), ' and foremost')
    await user.click(update(form))
    await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1))
    expect(api.post).not.toHaveBeenCalled()
  })

  it('switching a saved rule on in its form shows the preview, with the way to keep it off', async () => {
    rules[0]!.is_active = false
    const user = userEvent.setup()
    const form = await edit(user)
    await user.click(within(form).getByRole('switch', { name: 'Active' }))
    await user.click(update(form))
    const preview = await screen.findByRole('dialog', { name: /Test run/ })
    expect(api.put).not.toHaveBeenCalled()
    expect(within(preview).getByRole('button', { name: 'Save and activate' })).toBeEnabled()
    await user.click(within(preview).getByRole('button', { name: 'Save as inactive' }))
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith(
        '/api/v1/priority-rules/r1',
        expect.objectContaining({ is_active: false })
      )
    )
  })

  it('asks before typed text is lost', async () => {
    const user = userEvent.setup()
    const form = await edit(user)
    await user.type(within(form).getByLabelText('Name *'), '!')
    await user.keyboard('{Escape}')
    expect(screen.getByText('Discard your changes?')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Keep editing' }))
    expect(within(form).getByLabelText('Name *')).toHaveValue('KEV first!')
  })

  it('closes at once when nothing was changed', async () => {
    const user = userEvent.setup()
    await edit(user)
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
})
