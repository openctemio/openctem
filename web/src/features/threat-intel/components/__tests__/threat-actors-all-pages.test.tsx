/** The actors list holds every actor, also past one page of the API. */
import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/threat-intel',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Example' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
  usePermissions: () => ({ can: () => true, canAny: () => true, canAll: () => true }),
}))
const get = vi.fn()
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: (url: string) => get(url),
}))

import { ThreatActorsPanel } from '../threat-actors-panel'

const actors = Array.from({ length: 130 }, (_, i) => ({
  id: `a${i + 1}`,
  name: `Example actor ${i + 1}`,
  aliases: [],
  description: '',
  actor_type: 'apt',
  is_active: true,
  ttps: [],
  target_industries: [],
  target_regions: [],
  external_references: [],
  tags: [],
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}))

describe('ThreatActorsPanel', () => {
  it('finds an actor that is not on the first page of the API', async () => {
    get.mockImplementation(async (url: string) => {
      const page = Number(new URL(url, 'http://x').searchParams.get('page') ?? 1)
      return { data: actors.slice((page - 1) * 100, page * 100), total: actors.length }
    })
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <ThreatActorsPanel />
      </SWRConfig>
    )
    await screen.findByText('Example actor 1')
    await userEvent.type(screen.getByRole('searchbox', { name: /search actors/i }), 'actor 130')
    await waitFor(() => expect(screen.getByText('Example actor 130')).toBeInTheDocument())
  })
})
