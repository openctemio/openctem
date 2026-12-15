/**
 * A new rule that would be active re-prioritizes matching findings the moment
 * it is created. Create therefore shows the preview first and offers "Save as
 * inactive" beside "Create and activate"; nothing is saved before the choice.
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
vi.mock('swr', () => ({
  default: () => ({ data: { data: [] }, error: undefined, isLoading: false, mutate: vi.fn() }),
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

const saves = () => api.post.mock.calls.filter(([url]) => url === '/api/v1/priority-rules')

async function fillNewRule(user: ReturnType<typeof userEvent.setup>) {
  render(<PriorityRulesPage />)
  await user.click(screen.getAllByRole('button', { name: /Create rule/ })[0])
  const form = await screen.findByRole('dialog')
  await user.type(within(form).getByLabelText('Name *'), 'KEV first')
  await user.click(within(form).getByRole('button', { name: /Add condition/ }))
  await user.click(within(form).getByRole('button', { name: 'Create' }))
  // The preview opens over the form.
  return screen.findByRole('dialog', { name: /Test run: KEV first/ })
}

describe('Create priority rule: preview first', () => {
  it('Create shows the preview and saves nothing yet', async () => {
    const preview = await fillNewRule(userEvent.setup())
    expect(preview).toHaveTextContent('Nothing is saved yet')
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/priority-rules/dry-run', expect.anything())
    )
    expect(saves()).toHaveLength(0)
    expect(within(preview).getByRole('button', { name: 'Save as inactive' })).toBeEnabled()
    expect(within(preview).getByRole('button', { name: 'Create and activate' })).toBeEnabled()
  })

  it('"Save as inactive" creates the rule switched off', async () => {
    const user = userEvent.setup()
    const preview = await fillNewRule(user)
    await user.click(within(preview).getByRole('button', { name: 'Save as inactive' }))
    await waitFor(() => expect(saves()).toHaveLength(1))
    expect(saves()[0][1]).toMatchObject({ name: 'KEV first', is_active: false })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('"Create and activate" creates it active', async () => {
    const user = userEvent.setup()
    const preview = await fillNewRule(user)
    await user.click(within(preview).getByRole('button', { name: 'Create and activate' }))
    await waitFor(() => expect(saves()).toHaveLength(1))
    expect(saves()[0][1]).toMatchObject({ is_active: true })
  })

  it('"Back to the rule" returns to the form with nothing saved', async () => {
    const user = userEvent.setup()
    const preview = await fillNewRule(user)
    await user.click(within(preview).getByRole('button', { name: 'Back to the rule' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /Test run/ })).toBeNull())
    expect(screen.getByRole('dialog', { name: 'Create priority rule' })).toBeInTheDocument()
    expect(saves()).toHaveLength(0)
  })
})
