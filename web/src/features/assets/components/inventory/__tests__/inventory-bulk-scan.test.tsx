import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Asset } from '../../../types/asset.types'

const state = vi.hoisted(() => ({
  perms: new Set<string>(),
  trigger: vi.fn(),
  success: vi.fn(),
}))
vi.mock('../../../hooks/use-assets', () => ({
  updateAsset: vi.fn(),
  deleteAsset: vi.fn(),
  archiveAsset: vi.fn(),
}))
vi.mock('../../../hooks/use-asset-owners', () => ({ addAssetOwner: vi.fn() }))
vi.mock('../inventory-business-context-actions', () => ({
  InventoryBusinessContextActions: () => null,
  useBusinessContextAccess: () => ({ canUnit: false, canService: false }),
}))
vi.mock('swr', () => ({ default: () => ({ data: undefined, isLoading: false }) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/features/access-control/api/use-groups', () => ({
  useGroups: () => ({ data: undefined, isLoading: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => state.perms.has(p) }),
  useHasPermission: () => false,
}))
vi.mock('@/features/scans/components/lazy-dialogs', async () => ({
  LazyScanAssetsDialog: (await import('@/features/scans/components/scan-assets-dialog'))
    .ScanAssetsDialog,
}))
vi.mock('@/features/scans/components/target-picker/selection-summary', () => ({
  SelectionSummary: () => null,
}))
vi.mock('@/features/scans/components/scanner-select', async () => {
  const React = await import('react')
  return {
    useScannerOptions: () => ({
      options: [],
      availability: null,
      isLoading: false,
      error: undefined,
    }),
    ScannerSelect: ({ onChange }: { onChange: (v: string) => void }) => {
      React.useEffect(() => onChange('nuclei'), [onChange])
      return null
    },
  }
})
vi.mock('@/lib/api/scan-workflow-hooks', () => ({
  useQuickScan: () => ({ trigger: state.trigger }),
  invalidateScanRunsCache: vi.fn(),
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({ useScanZones: () => ({ data: undefined }) }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('sonner', () => ({
  toast: { success: (...a: unknown[]) => state.success(...a), error: vi.fn(), warning: vi.fn() },
}))

import { InventoryBulkBar } from '../inventory-bulk-bar'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const C = '33333333-3333-4333-8333-333333333333'
const a = (id: string, type: string, name: string) =>
  ({ id, type, name, tags: [] }) as unknown as Asset

async function openMore(selected: Asset[]) {
  render(<InventoryBulkBar selected={selected} canWrite onClear={vi.fn()} onDone={vi.fn()} />)
  await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
}

beforeEach(() => {
  state.perms = new Set(['scans:write', 'scans:execute', 'assets:write'])
  state.trigger.mockReset().mockResolvedValue({ scan_run_id: 'r', scan_id: 's', status: 'pending' })
  state.success.mockReset()
})

describe('bulk Scan', () => {
  it('sends the selected ids that fit in one request; other types are skipped', async () => {
    await openMore([
      a(A, 'domain', 'a.example.com'),
      a(B, 'ip_address', '192.0.2.5'),
      a(C, 'repository', 'example-org/api'),
    ])
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Scan' }))
    const dialog = await screen.findByTestId('scan-assets-dialog')
    expect(dialog).toHaveTextContent('1 asset skipped')
    await userEvent.click(screen.getByRole('button', { name: /Start scan/ }))
    expect(state.trigger).toHaveBeenCalledTimes(1)
    const req = state.trigger.mock.calls[0][0]
    expect(req.asset_ids).toEqual([A, B])
    expect(req.targets).toBeUndefined()
  })

  it('is dimmed with the reason when nothing selected fits', async () => {
    await openMore([a(A, 'repository', 'example-org/api')])
    const item = await screen.findByRole('menuitem', { name: /^Scan/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('A repository is scanned through an asset group')
    await userEvent.click(item)
    expect(state.trigger).not.toHaveBeenCalled()
  })

  it('is absent without scans:execute', async () => {
    state.perms.delete('scans:execute')
    await openMore([a(A, 'domain', 'a.example.com')])
    expect(screen.queryByRole('menuitem', { name: 'Scan' })).not.toBeInTheDocument()
  })
})
