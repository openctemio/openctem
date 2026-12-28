import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import { AI_CONFIG_ENDPOINT } from '@/features/ai-triage/lib/ai-config'

import AISettingsPage from '../page'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: () => true,
  useHasPermission: () => true,
}))
let mayReadUsage = true
vi.mock('@/context/permission-provider', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/context/permission-provider')>()),
  usePermissionsSafe: () => ({ permissions: [], hasPermission: () => mayReadUsage }),
}))
vi.mock('next/navigation', async (importOriginal) => ({
  ...(await importOriginal<typeof import('next/navigation')>()),
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: ['ai_triage'], isLoading: false }),
}))
vi.mock('@/context/tenant-provider', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'owner' } }),
}))

const fetchMock = vi.fn()
const pathOf = (input: RequestInfo | URL) =>
  new URL(typeof input === 'string' ? input : input.toString(), 'http://localhost').pathname

function show(fallback: Record<string, unknown> = {}) {
  return render(
    <SWRConfig
      value={{
        provider: () => new Map(),
        dedupingInterval: 0,
        shouldRetryOnError: false,
        fallback,
      }}
    >
      <AISettingsPage />
    </SWRConfig>
  )
}

describe('Settings > AI when its reads fail', () => {
  beforeEach(() => {
    fetchMock.mockReset().mockImplementation(
      async () =>
        new Response('{"code":"INTERNAL_ERROR","message":"internal error"}', {
          status: 500,
          headers: { 'content-type': 'application/json' },
        })
    )
    vi.stubGlobal('fetch', fetchMock)
    window.history.replaceState(null, '', '/settings/ai')
    mayReadUsage = true
  })
  afterEach(() => vi.unstubAllGlobals())

  it('the first tab says it once, and Retry reads the setting again', async () => {
    show()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent("Couldn't load AI triage")
    expect(screen.getAllByRole('alert')).toHaveLength(1)
    fetchMock.mockClear()
    await userEvent.click(within(alert).getByRole('button', { name: 'Retry' }))
    await waitFor(() =>
      expect(fetchMock.mock.calls.map(([u]) => pathOf(u))).toContain(
        '/api/v1/organization/settings/ai'
      )
    )
  })

  it.each([
    ['Use cases', ["Couldn't load use cases", "Couldn't load changes without a person"]],
    ['Assistant', ["Couldn't load assistant"]],
    ['Features', ["Couldn't load automatic triage", "Couldn't load AI agents"]],
    ['Limits and data', ["Couldn't load use and limits", "Couldn't load data masking"]],
  ])('%s: each part says so with a retry, and claims nothing', async (tab, titles) => {
    show()
    await screen.findByRole('alert')
    await userEvent.click(screen.getByRole('tab', { name: tab }))
    for (const title of ["Couldn't load AI settings", ...titles]) {
      const said = await screen.findByText((text) => text.toLowerCase() === title.toLowerCase())
      const alert = said.closest('[role="alert"]') as HTMLElement
      expect(within(alert).getByRole('button', { name: 'Retry' })).toBeEnabled()
    }
    const main = screen.getByRole('main')
    expect(main).not.toHaveTextContent(/0 tokens used|No monthly limit is set/)
    expect(main).not.toHaveTextContent(/AI is off|AI triage is off/)
  })

  it('a person who may not read the usage sees no figure and no endless loading', async () => {
    mayReadUsage = false
    show()
    await screen.findByRole('alert')
    await userEvent.click(screen.getByRole('tab', { name: 'Limits and data' }))
    await screen.findByText("Couldn't load data masking")
    const usage = document.querySelector('#ai-usage')
    expect(usage).toHaveTextContent('You do not have the permission to view AI triage.')
    expect(usage).not.toHaveTextContent(/0 tokens used/)
    expect(usage?.querySelector('[data-slot="skeleton"]')).toBeNull()
  })

  it("the copy from the sign-in does not pass as this month's use", async () => {
    show({ [AI_CONFIG_ENDPOINT]: { tokensUsedThisMonth: 0, monthlyTokenLimit: 0 } })
    await screen.findByRole('alert')
    await userEvent.click(screen.getByRole('tab', { name: 'Limits and data' }))
    expect(
      await screen.findByText((text) => text.toLowerCase() === "couldn't load use and limits")
    ).toBeInTheDocument()
    expect(screen.getByRole('main')).not.toHaveTextContent(/0 tokens used|No monthly limit is set/)
  })
})
