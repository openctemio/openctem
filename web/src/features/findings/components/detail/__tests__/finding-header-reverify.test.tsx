/**
 * Re-verify follows the verification plan the page already reads: offered
 * where a safe check can run, off with the server's reason where it cannot.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { FindingDetail } from '../../../types'

const requestValidation = vi.fn()
let mayVerify = true
let safeCheck: { kind: string; available: boolean; reason?: string } | undefined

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
  title: 'Password hashed with MD5',
  source: 'sast',
  assets: [],
} as unknown as FindingDetail

beforeEach(() => {
  mayVerify = true
  safeCheck = undefined
  requestValidation.mockReset().mockResolvedValue({})
})

describe('Re-verify on the finding page', () => {
  it('asks first, then runs, where a safe check can run', async () => {
    safeCheck = { kind: 'safe_check', available: true }
    render(<FindingHeader finding={finding} status="new" />)
    await userEvent.click(screen.getByRole('button', { name: 'Re-verify' }))
    await userEvent.click(screen.getByRole('button', { name: 'Run safe check' }))
    expect(requestValidation).toHaveBeenCalled()
  })

  it('stands in More with the reason where it cannot, and asks nothing', async () => {
    safeCheck = {
      kind: 'safe_check',
      available: false,
      reason: 'asset_not_network_addressable',
    }
    render(<FindingHeader finding={finding} status="new" />)
    expect(screen.queryByRole('button', { name: 'Re-verify' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    const item = await screen.findByRole('menuitem', { name: /^Re-verify/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(
      screen.getByLabelText('Re-verify: The asset has no network address.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run safe check' })).toBeNull()
  })

  it('is not named at all without the verify permission', async () => {
    mayVerify = false
    safeCheck = { kind: 'safe_check', available: false, reason: 'no_asset' }
    render(<FindingHeader finding={finding} status="new" />)
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    await screen.findByRole('menuitem', { name: 'Copy link' })
    expect(screen.queryByRole('menuitem', { name: /Re-verify/ })).toBeNull()
  })
})
