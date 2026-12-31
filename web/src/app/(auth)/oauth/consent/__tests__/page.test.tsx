import { render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useCanMutate, useHasPermission, Permission } from '@/lib/permissions'

import ConsentPage from '../page'

vi.mock('@/context/tenant-provider', () => ({
  TenantProvider: ({ children }: { children: React.ReactNode }) => children,
  useTenant: () => ({ currentTenant: { id: 't1', role: 'owner' }, tenants: [] }),
}))
vi.mock('@/components/step-up-dialog', () => ({ StepUpDialogHost: () => null }))
vi.mock('@/lib/server-translator', () => ({ serverTranslator: vi.fn() }))
vi.mock('@/features/mcp-oauth/components/consent-view', () => ({
  ConsentView: function Rights() {
    const turnOn = useCanMutate('PUT /api/v1/mcp-access/settings')
    const guide = useHasPermission(Permission.ApiKeysRead)
    return <p>{`turn on ${turnOn}, guide ${guide}`}</p>
  },
}))

// The page is outside the app shell, which loads the person's rights elsewhere.
describe('the permission page knows the rights of its person', () => {
  let permissions: string[] = []
  beforeEach(() => {
    localStorage.clear()
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ permissions, version: 1 })))
    )
  })
  afterEach(() => vi.unstubAllGlobals())

  it('of an owner', async () => {
    permissions = ['settings:write', 'integrations:api_keys:read']
    render(await ConsentPage({ searchParams: Promise.resolve({ request: 'r1' }) }))
    expect(await screen.findByText('turn on true, guide true')).toBeVisible()
  })

  it('of a person without them', async () => {
    permissions = ['dashboard:read']
    render(await ConsentPage({ searchParams: Promise.resolve({ request: 'r1' }) }))
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled())
    expect(await screen.findByText('turn on false, guide false')).toBeVisible()
  })
})
