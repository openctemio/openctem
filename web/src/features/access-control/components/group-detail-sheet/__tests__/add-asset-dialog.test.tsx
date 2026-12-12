import { describe, it, expect, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AddAssetDialog } from '../add-asset-dialog'

vi.mock('@/features/assets/hooks/use-assets', () => ({
  useAssets: () => ({
    assets: [
      { id: 'a1', name: '192.0.2.10', type: 'ip_address' },
      { id: 'a2', name: 'Billing account', type: 'cloud_account' },
    ],
    isLoading: false,
  }),
}))

function open(onAssign = vi.fn().mockResolvedValue(undefined)) {
  render(
    <AddAssetDialog
      open
      onOpenChange={vi.fn()}
      isAssigning={false}
      onAssign={onAssign}
      existingAssets={[{ asset_id: 'a2' } as never]}
    />
  )
  return { onAssign, list: screen.getByRole('listbox', { name: 'Select asset' }) }
}

describe('assigning an asset to a team', () => {
  it('lists the assets as options a keyboard can choose, with the type in words', async () => {
    const { onAssign, list } = open()
    const option = within(list).getByRole('option', { name: /192\.0\.2\.10/ })
    expect(option).toHaveTextContent('IP address')
    expect(list).not.toHaveTextContent('ip_address')
    expect(screen.getByRole('button', { name: 'Assign' })).toBeDisabled()

    option.focus()
    await userEvent.keyboard('{Enter}')
    expect(option).toHaveAttribute('aria-selected', 'true')
    await userEvent.click(screen.getByRole('button', { name: 'Assign' }))
    expect(onAssign).toHaveBeenCalledWith('a1', 'secondary')
  })

  it('marks an asset the team already has as unavailable and does not choose it', async () => {
    const { list } = open()
    const taken = within(list).getByRole('option', { name: /Billing account/ })
    expect(taken).toHaveAttribute('aria-disabled', 'true')
    expect(taken).toHaveTextContent('Cloud account')
    await userEvent.click(taken)
    expect(taken).toHaveAttribute('aria-selected', 'false')
    expect(screen.getByRole('button', { name: 'Assign' })).toBeDisabled()
  })

  it('ties the search and ownership labels to their fields', () => {
    open()
    expect(screen.getByLabelText('Select asset', { selector: 'input' })).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Ownership type' })).toBeInTheDocument()
  })
})
