import { Suspense } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'

/**
 * The Limits tab asks for the permission the API checks for a limit and a
 * module deny (`platform.tenants.limits.write`): the Billing role holds it and
 * nothing else that writes.
 */
const admin = vi.hoisted(() => ({
  permissions: [] as string[],
  max: undefined as string[] | undefined,
  status: 'active',
}))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => ({
    role: 'readonly',
    permissions: admin.permissions,
    max_permissions: admin.max,
  }),
  useAdminOrNull: () => ({
    role: 'readonly',
    permissions: admin.permissions,
    max_permissions: admin.max,
  }),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/organizations/t1',
  useSearchParams: () => new URLSearchParams('tab=limits'),
}))
vi.mock('@/hooks/use-url-param', async (orig) => ({
  ...(await orig<typeof import('@/hooks/use-url-param')>()),
  useUrlFilter: () => ['limits', vi.fn()],
}))
vi.mock('../api/use-admin-organizations', async (orig) => ({
  ...(await orig<typeof import('../api/use-admin-organizations')>()),
  useOrganization: () => ({
    data: { id: 't1', name: 'Example Corp', slug: 'example-corp', status: admin.status },
    isLoading: false,
    mutate: vi.fn(),
  }),
}))
const panel = (name: string) =>
  function Panel({ canManage }: { canManage: boolean }) {
    return <p>{`${name}: ${canManage ? 'can change' : 'read only'}`}</p>
  }
vi.mock('../components/organization-limits-panel', () => ({
  OrganizationLimitsPanel: panel('limits'),
}))
vi.mock('../components/organization-ai-budget-panel', () => ({
  OrganizationAIBudgetPanel: panel('ai budget'),
}))
vi.mock('../components/organization-modules-panel', () => ({
  OrganizationModulesPanel: panel('modules'),
}))

const { default: AdminOrganizationPage } =
  await import('@console/app/(console)/organizations/[tenantId]/page')

async function open(permissions: string[], max?: string[], status = 'active') {
  Object.assign(admin, { permissions, max, status })
  await act(async () => {
    render(
      <Suspense>
        <AdminOrganizationPage params={Promise.resolve({ tenantId: 't1' })} />
      </Suspense>
    )
  })
}

describe('the Limits tab of an organization', () => {
  beforeEach(() => vi.clearAllMocks())

  it('the Billing role changes limits, the AI budget and modules', async () => {
    await open(['platform.tenants.read', 'platform.tenants.limits.write'])
    for (const name of ['limits', 'ai budget', 'modules']) {
      expect(await screen.findByText(`${name}: can change`)).toBeInTheDocument()
    }
  })

  it('creating a first owner does not let anyone change limits', async () => {
    await open(['platform.tenants.read', 'platform.tenants.owner_bootstrap'])
    for (const name of ['limits', 'ai budget', 'modules']) {
      expect(await screen.findByText(`${name}: read only`)).toBeInTheDocument()
    }
  })
})

describe('suspension from a read-only session', () => {
  it('is offered to one who may unlock it', async () => {
    await open(['platform.tenants.read'], ['platform.tenants.lifecycle'], 'suspended')
    expect(await screen.findByRole('button', { name: 'Lift suspension' })).toBeInTheDocument()
  })

  it('is not offered to one whose role could never do it', async () => {
    await open(['platform.tenants.read'], ['platform.tenants.read'], 'suspended')
    await screen.findByRole('heading', { name: 'Example Corp' })
    expect(screen.queryByRole('button', { name: 'Lift suspension' })).toBeNull()
  })
})
