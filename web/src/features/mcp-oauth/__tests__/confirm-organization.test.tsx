import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'

import ConfirmPage from '@/app/(auth)/mcp/confirm/[id]/page'

const ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'

let search = ''
vi.mock('next/navigation', () => ({
  useRouter: () => ({ replace: vi.fn() }),
  usePathname: () => `/mcp/confirm/0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b`,
  useSearchParams: () => new URLSearchParams(search),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/server-translator', () => ({ serverTranslator: vi.fn() }))

const ACME = { id: 't-acme', name: 'Acme', slug: 'acme', role: 'member' }
const NOVA = { id: 't-nova', name: 'Nova Pay', slug: 'nova', role: 'member' }
const tenant = {
  currentTenant: ACME,
  tenants: [ACME, NOVA],
  error: null,
  loadTenants: vi.fn(),
  switchTeam: vi.fn(async (_id: string, _opts?: unknown) => {}),
}
vi.mock('@/context/tenant-provider', () => ({
  TenantProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  useTenant: () => tenant,
}))

async function open() {
  render(await ConfirmPage({ params: Promise.resolve({ id: ID }) }))
}

describe('a confirmation link that names its organization', () => {
  let fetchFn: ReturnType<typeof vi.fn>
  beforeEach(() => {
    search = ''
    tenant.currentTenant = ACME
    tenant.switchTeam = vi.fn(async () => {
      tenant.currentTenant = NOVA
    })
    fetchFn = vi.fn(async () => new Response('{}', { status: 404 }))
    vi.stubGlobal('fetch', fetchFn)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('opens the named organization before it asks for the request', async () => {
    search = `org=${NOVA.id}`
    await open()
    expect(await screen.findByText(/No such request for you in Nova Pay/)).toBeInTheDocument()
    expect(tenant.switchTeam).toHaveBeenCalledWith(NOVA.id, { keepLocation: true })
  })

  it('answers a non-member as it answers an unknown request', async () => {
    search = 'org=t-someone-elses'
    await open()
    expect(await screen.findByText(/No such request for you in Acme/)).toBeInTheDocument()
    expect(tenant.switchTeam).not.toHaveBeenCalled()
  })

  it('says why the named organization would not open, and asks it nothing', async () => {
    search = `org=${NOVA.id}`
    tenant.switchTeam = vi.fn(async () => {
      throw Object.assign(new Error('refused'), { code: 'MFA_IDP_EVIDENCE_REQUIRED' })
    })
    await open()
    expect(await screen.findByText('Nova Pay needs you to sign in through it')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled())
    expect(fetchFn).not.toHaveBeenCalled()
    expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument()
  })
})
