/** The header says since when an open finding was not seen. */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'

const requestValidation = vi.fn()
const mayVerify = true
const safeCheck: { kind: string; available: boolean } | undefined = undefined

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useCanMutate: () => false,
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => false,
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => p === 'findings:verify' && mayVerify }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't' } }),
  useCurrentTenantId: () => 't',
}))
vi.mock('@/features/ai-triage/components', () => ({ AITriageButton: () => null }))
vi.mock('../../create-ticket-dialog', () => ({ CreateTicketDialog: () => null }))
vi.mock('../../mark-duplicate-dialog', () => ({ MarkDuplicateDialog: () => null }))
vi.mock('../../../hooks/use-can-create-ticket', () => ({ useCanCreateTicket: () => false }))
vi.mock('../../../api/use-findings-api', async (orig) => ({
  ...(await orig<typeof import('../../../api/use-findings-api')>()),
  useRequestValidationApi: () => ({ trigger: requestValidation, isMutating: false }),
}))
vi.mock('../../../api/use-finding-verification', async (orig) => ({
  ...(await orig<typeof import('../../../api/use-finding-verification')>()),
  useFindingVerificationPlan: (id: string | null) => ({
    data: id && safeCheck ? { methods: [safeCheck] } : undefined,
  }),
}))

const { FindingHeader } = await import('../finding-header')

const finding = {
  id: 'f1',
  title: 'Outdated PHP',
  source: 'dast',
  assets: [],
  observation: 'stale',
  lastSeenAt: '2026-11-05T09:00:00Z',
} as unknown as FindingDetail

describe('the finding page header', () => {
  it('says since when an open finding was not seen', () => {
    render(<FindingHeader finding={finding} status="new" />)
    expect(screen.getByText(/^Not seen since .*2026/)).toBeInTheDocument()
  })

  it('says nothing once the finding is closed', () => {
    render(<FindingHeader finding={finding} status="resolved" />)
    expect(screen.queryByText(/Not seen since/)).not.toBeInTheDocument()
  })
})
