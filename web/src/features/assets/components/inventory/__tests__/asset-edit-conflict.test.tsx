/**
 * Two people edit one asset: the second one is told, keeps what was typed and
 * decides (server/docs/specs/asset-two-editors.md).
 */
import { useEffect } from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'
import type { Asset } from '../../../types'

const api = vi.hoisted(() => ({ updateAsset: vi.fn() }))
vi.mock('../../../hooks/use-assets', () => ({ createAsset: vi.fn(), updateAsset: api.updateAsset }))
vi.mock('@/features/asset-groups', () => ({ AssetGroupSelect: () => null }))
vi.mock('../../asset-risk-impact-notice', () => ({ AssetRiskImpactNotice: () => null }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

import { useInventoryAssetForms } from '../inventory-asset-forms'

const asset = {
  id: 'a1',
  name: 'web-01',
  type: 'host',
  criticality: 'medium',
  scope: 'internal',
  exposure: 'private',
  ownerRef: 'Web team',
  tags: [],
  metadata: {},
} as unknown as Asset

function Page() {
  const forms = useInventoryAssetForms(undefined, () => {})
  const { openEdit } = forms
  useEffect(() => openEdit(asset), []) // eslint-disable-line react-hooks/exhaustive-deps
  return <>{forms.dialogs}</>
}

beforeEach(() => {
  vi.clearAllMocks()
  api.updateAsset.mockResolvedValue({})
})

describe('saving an asset', () => {
  it('sends only the field that was changed', async () => {
    const user = userEvent.setup()
    render(<Page />)
    await user.type(await screen.findByLabelText('Owner reference'), ' EU')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(api.updateAsset).toHaveBeenCalled())
    expect(api.updateAsset).toHaveBeenCalledWith('a1', {
      ownerRef: 'Web team EU',
      expected: { ownerRef: 'Web team' },
    })
  })

  it('shows what someone else saved, keeps the typed text, and saving again replaces it', async () => {
    api.updateAsset.mockRejectedValueOnce(
      new ApiClientError('changed', 'ASSET_CHANGED', 409, {
        asset_id: 'a1',
        current: { owner_ref: 'Cloud team' },
      })
    )
    const user = userEvent.setup()
    render(<Page />)
    const owner = await screen.findByLabelText('Owner reference')
    await user.type(owner, ' EU')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(
      await screen.findByText(
        'Someone else changed this to "Cloud team". Save again to replace it.'
      )
    ).toBeInTheDocument()
    expect(owner).toHaveValue('Web team EU')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(api.updateAsset).toHaveBeenCalledTimes(2))
    expect(api.updateAsset).toHaveBeenLastCalledWith('a1', {
      ownerRef: 'Web team EU',
      expected: { ownerRef: 'Cloud team' },
    })
  })
})
