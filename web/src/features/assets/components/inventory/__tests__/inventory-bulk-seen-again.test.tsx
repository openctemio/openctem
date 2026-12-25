import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { Asset } from '../../../types/asset.types'

const api = vi.hoisted(() => ({
  keepAssetsHidden: vi.fn(),
  setAssetsStatus: vi.fn(),
  success: vi.fn(),
  error: vi.fn(),
}))
vi.mock('../../../api/triage-api', async (orig) => ({
  ...(await orig<typeof import('../../../api/triage-api')>()),
  keepAssetsHidden: api.keepAssetsHidden,
  setAssetsStatus: api.setAssetsStatus,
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
  usePermissions: () => ({ can: () => false }),
  useHasPermission: () => false,
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('sonner', () => ({
  toast: {
    success: (...a: unknown[]) => api.success(...a),
    error: (...a: unknown[]) => api.error(...a),
    warning: vi.fn(),
  },
}))

import { InventoryBulkBar } from '../inventory-bulk-bar'

const asset = (id: string, outOfScopeKind?: string) =>
  ({ id, type: 'domain', name: `${id}.example.com`, tags: [], outOfScopeKind }) as unknown as Asset
const onDone = vi.fn()

async function openMore(selected: Asset[], canWrite = true) {
  render(
    <InventoryBulkBar selected={selected} canWrite={canWrite} onClear={vi.fn()} onDone={onDone} />
  )
  await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
}

beforeEach(() => {
  Object.values(api).forEach((f) => f.mockReset())
  onDone.mockReset()
  api.keepAssetsHidden.mockResolvedValue({ updated: 2, failed: 0 })
  api.setAssetsStatus.mockResolvedValue({ updated: 1, failed: 0 })
})

const mixed = [
  asset('a', 'archived_seen'),
  asset('r', 'retired_seen'),
  asset('n'),
  asset('h', 'archived'),
]

describe('assets seen again, answered for a selection', () => {
  it('keeps hidden only those that were seen again', async () => {
    await openMore(mixed)
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Keep hidden (2)' }))
    expect(api.keepAssetsHidden).toHaveBeenCalledWith(['a', 'r'])
    expect(api.success).toHaveBeenCalledWith('2 stay hidden')
    expect(onDone).toHaveBeenCalled()
  })

  it('brings back only the archived ones', async () => {
    await openMore(mixed)
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Bring back (1)' }))
    expect(api.setAssetsStatus).toHaveBeenCalledWith(['a'], 'active')
  })

  it('says so when nothing changed', async () => {
    api.keepAssetsHidden.mockResolvedValue({ updated: 0, failed: 2 })
    await openMore(mixed)
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Keep hidden (2)' }))
    expect(api.error).toHaveBeenCalled()
  })

  it('is absent when nothing selected was seen again', async () => {
    await openMore([asset('n'), asset('h', 'archived')])
    expect(screen.queryByRole('menuitem', { name: /Keep hidden|Bring back/ })).toBeNull()
  })
})
