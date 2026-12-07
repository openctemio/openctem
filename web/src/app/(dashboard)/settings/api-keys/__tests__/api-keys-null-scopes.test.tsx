/**
 * The API keys page against a key the API sends with `scopes: null` (the
 * column allows null). The page reads through the real list hook, so this
 * proves the value is normalised where the response is read.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import { I18nProvider } from '@/context/i18n-provider'
import { normalizeApiKey, normalizeApiKeyList } from '@/features/api-keys/lib/normalize-api-key'
import type { APIKey } from '@/features/api-keys/types/api-key.types'
import APIKeysPage from '../page'

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'owner' } }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/api-keys',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/lib/permissions', async (orig) => {
  const mod = await orig<typeof import('@/lib/permissions')>()
  const all = Object.values(mod.Permission) as string[]
  return {
    ...mod,
    Can: ({ children }: { children: ReactNode }) => <>{children}</>,
    usePermissions: () => ({
      permissions: all,
      isAdmin: () => true,
      isOwner: () => true,
      can: () => true,
      isLoading: false,
      tenantRole: 'owner',
    }),
    useCanMutate: () => true,
  }
})

const BASE = {
  key_prefix: 'oct_7f3a',
  rate_limit: 0,
  status: 'active',
  use_count: 0,
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
}
const LIST = {
  data: [
    { ...BASE, id: 'k1', name: 'Key with null scopes', scopes: null },
    { ...BASE, id: 'k2', name: 'Key with scopes', scopes: ['assets:read'] },
    { ...BASE, id: 'k3', name: 'Key without scopes field' },
  ],
  total: 3,
  page: 1,
  per_page: 25,
  total_pages: 1,
}

vi.mock('@/lib/api/client', () => ({
  get: vi.fn(async (url: string) =>
    url.includes('policy')
      ? { max_lifetime_days: 90, default_max_lifetime_days: 90, ceiling_days: 365 }
      : LIST
  ),
  post: vi.fn(),
  put: vi.fn(),
  del: vi.fn(),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

describe('API key with scopes: null', () => {
  it('normalises null or missing scopes to an empty list where the response is read', () => {
    expect(normalizeApiKey({ ...BASE, id: 'a', name: 'a', scopes: null }).scopes).toEqual([])
    expect(normalizeApiKey({ ...BASE, id: 'a', name: 'a' }).scopes).toEqual([])
    expect(normalizeApiKeyList({ data: LIST.data as unknown as APIKey[] }).data[0].scopes).toEqual(
      []
    )
  })

  it('the page shows every key instead of the crash screen', async () => {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <I18nProvider locale="en">
          <APIKeysPage />
        </I18nProvider>
      </SWRConfig>
    )
    await waitFor(() =>
      expect(screen.getAllByText('Key with null scopes').length).toBeGreaterThan(0)
    )
    expect(screen.getAllByText('Key with scopes').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Key without scopes field').length).toBeGreaterThan(0)
  })
})
