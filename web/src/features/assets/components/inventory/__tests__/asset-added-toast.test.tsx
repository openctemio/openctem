/**
 * UX-353: after Add asset the toast opens the new asset, which the list
 * (sorted by risk, maybe filtered) may not show.
 */
import { describe, expect, it, vi } from 'vitest'
import { act, render, renderHook } from '@testing-library/react'

const push = vi.fn()
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))
const toastSuccess = vi.hoisted(() => vi.fn())
vi.mock('sonner', () => ({ toast: { success: toastSuccess, error: vi.fn() } }))
vi.mock('../../../hooks/use-assets', () => ({
  createAsset: vi.fn(async () => ({ id: '11111111-2222-4333-8444-555555555555' })),
  updateAsset: vi.fn(),
}))
const captured = vi.hoisted(() => ({ submit: undefined as undefined | ((d: object) => unknown) }))
vi.mock('../../asset-form-dialog-shared', () => ({
  AssetFormDialogShared: (p: { open: boolean; onSubmit: (d: object) => unknown }) => {
    if (p.open) captured.submit = p.onSubmit
    return null
  },
}))
vi.mock('../../asset-delete-dialog-shared', () => ({ AssetDeleteDialogShared: () => null }))

import { useInventoryAssetForms } from '../inventory-asset-forms'

describe('Add asset toast', () => {
  it('offers Open, which goes to the new asset', async () => {
    const { result } = renderHook(() => useInventoryAssetForms(undefined, vi.fn()))
    act(() =>
      result.current.openCreate({
        type: 'domain',
        label: 'Domain',
        plural: 'Domains',
        attributes: [],
        columns: [],
        facets: [],
        scannable: true,
      } as never)
    )
    render(<>{result.current.dialogs}</>)
    await act(async () => {
      await captured.submit?.({ name: 'shop.example.com' })
    })
    const [, opts] = toastSuccess.mock.calls[0] as [string, { action: { onClick: () => void } }]
    opts.action.onClick()
    expect(push).toHaveBeenCalledWith('/assets/11111111-2222-4333-8444-555555555555')
  })
})
