/**
 * The finding page has one "check again" button: Retest. The reachability
 * check is in More, offered where a safe check can run and off with the
 * server's reason where it cannot.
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
vi.mock('../../../api/use-finding-retests', () => ({
  useFindingRetests: (id: string | null) => ({
    data: id ? { can_retest: true, data: [] } : undefined,
  }),
  useRequestRetest: () => ({ trigger: vi.fn(), isMutating: false }),
}))
vi.mock('../../../api/use-finding-retest-check', () => ({
  useFindingRetestCheck: () => ({ data: undefined }),
}))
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
const en = (await import('@/lib/i18n/dictionaries/en/findings.json')).default as Record<
  string,
  string
>
const vn = (await import('@/lib/i18n/dictionaries/vi/findings.json')).default as Record<
  string,
  string
>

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

async function openMenu() {
  await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
  await screen.findByRole('menuitem', { name: 'Copy link' })
}

describe('Checking a finding again', () => {
  it('has exactly one button for it, and the reachability check is in More', async () => {
    safeCheck = { kind: 'safe_check', available: true }
    render(<FindingHeader finding={finding} status="fix_applied" />)
    expect(screen.getAllByRole('button', { name: /retest|verify|check/i })).toHaveLength(1)
    expect(screen.getByRole('button', { name: 'Retest' })).toBeInTheDocument()
    await openMenu()
    expect(screen.getByRole('menuitem', { name: 'Check reachability' })).toBeInTheDocument()
  })

  it('names the two in both languages', () => {
    expect(en['findings.header.retestNow']).toBe('Retest')
    expect(vn['findings.header.retestNow']).toBe('Kiểm tra lại')
    expect(en['findings.header.checkReachability']).toBe('Check reachability')
    expect(vn['findings.header.checkReachability']).toBe('Kiểm tra máy còn kết nối được')
  })

  it('asks first, then runs the same call, where a safe check can run', async () => {
    safeCheck = { kind: 'safe_check', available: true }
    render(<FindingHeader finding={finding} status="new" />)
    await openMenu()
    await userEvent.click(screen.getByRole('menuitem', { name: 'Check reachability' }))
    await userEvent.click(screen.getByRole('button', { name: 'Run safe check' }))
    expect(requestValidation).toHaveBeenCalled()
  })

  it('is off with the reason where it cannot, and asks nothing', async () => {
    safeCheck = {
      kind: 'safe_check',
      available: false,
      reason: 'asset_not_network_addressable',
    }
    render(<FindingHeader finding={finding} status="new" />)
    await openMenu()
    const item = screen.getByRole('menuitem', { name: /^Check reachability/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(
      screen.getByLabelText('Check reachability: The asset has no network address.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run safe check' })).toBeNull()
  })

  it('is not named at all without the verify permission', async () => {
    mayVerify = false
    safeCheck = { kind: 'safe_check', available: false, reason: 'no_asset' }
    render(<FindingHeader finding={finding} status="new" />)
    await openMenu()
    expect(screen.queryByRole('menuitem', { name: /Check reachability/ })).toBeNull()
  })
})
