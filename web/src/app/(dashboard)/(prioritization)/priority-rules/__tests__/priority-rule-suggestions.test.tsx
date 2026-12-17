/**
 * A new priority rule may start from a suggestion (always P0): Use fills the
 * name, the class and the conditions; Create still shows the preview first.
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
const SUGGESTIONS = {
  kind: 'priority',
  suggestions: [
    {
      id: 'data.kevCrownJewel',
      source: 'data',
      tighten: true,
      text: 'priority.kevCrownJewelData',
      params: { count: '3' },
      rule: {
        name: 'Known exploited on a crown jewel',
        priority_class: 'P0',
        conditions: [
          { field: 'is_in_kev', operator: 'eq', value: true },
          { field: 'asset_is_crown_jewel', operator: 'eq', value: true },
        ],
      },
    },
  ],
}
vi.mock('swr', () => ({
  default: (key: string | null) => ({
    data: key?.startsWith('/api/v1/rule-suggestions/') ? SUGGESTIONS : { data: [] },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

beforeEach(() => {
  api.post.mockReset()
  api.post.mockResolvedValue({
    evaluated: 10,
    open_findings: 10,
    matched: 3,
    floored: 0,
    capped: false,
    cap: 5000,
    sample: [],
    would_be_distribution: { P0: 3 },
  })
})

describe('Create priority rule: suggestions', () => {
  it('Use fills the class and conditions, and Create previews before saving', async () => {
    const user = userEvent.setup()
    render(<PriorityRulesPage />)
    await user.click(screen.getAllByRole('button', { name: /Create rule/ })[0])
    const form = await screen.findByRole('dialog')
    const line = 'Tighten: Known exploited vulnerabilities on crown jewels are P0 (3 open now)'
    await user.click(within(form).getByRole('button', { name: `Use: ${line}` }))
    expect(within(form).getByLabelText('Name *')).toHaveValue(
      'Known exploited vulnerabilities on crown jewels are P0 (3 open now)'
    )
    expect(api.post).not.toHaveBeenCalled()
    await user.click(within(form).getByRole('button', { name: 'Create' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith(
        '/api/v1/priority-rules/dry-run',
        expect.objectContaining({
          priority_class: 'P0',
          conditions: [
            { field: 'is_in_kev', operator: 'eq', value: true },
            { field: 'asset_is_crown_jewel', operator: 'eq', value: true },
          ],
        })
      )
    )
    expect(api.post.mock.calls.filter(([url]) => url === '/api/v1/priority-rules')).toHaveLength(0)
  })
})
