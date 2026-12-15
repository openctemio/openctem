/**
 * UX-380: Add asset says on the field when the name is not a name of the
 * type, sends nothing, and shows the API's refusal on the same field.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('@/features/asset-groups', () => ({ AssetGroupSelect: () => null }))
vi.mock('../asset-risk-impact-notice', () => ({ AssetRiskImpactNotice: () => null }))

import { AssetFormDialogShared } from '../asset-form-dialog-shared'
import type { FormFieldConfig } from '../../types/form-field.types'
import type { Asset } from '../../types'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const FIELDS: FormFieldConfig[] = [
  { name: 'name', label: 'Name', type: 'text', required: true, fullWidth: true },
]

function open(props: Partial<Parameters<typeof AssetFormDialogShared>[0]> = {}) {
  const onSubmit = vi.fn(async () => true as boolean | { fieldErrors: Record<string, string> })
  const onOpenChange = vi.fn()
  render(
    <AssetFormDialogShared
      open
      onOpenChange={onOpenChange}
      title="Add domain"
      fields={FIELDS}
      assetType="domain"
      onSubmit={onSubmit}
      isSubmitting={false}
      {...props}
    />
  )
  return { onSubmit, onOpenChange }
}

describe('Add asset with a name that is not of its type', () => {
  it('marks the name, says what to enter and sends nothing', async () => {
    const { onSubmit } = open()
    const name = screen.getByLabelText(/Name/)
    await userEvent.type(name, 'not a domain !!')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Enter a host name such as example.com.'
    )
    expect(name).toHaveAttribute('aria-invalid', 'true')
    expect(name).toHaveFocus()
    expect(onSubmit).not.toHaveBeenCalled()
    // No promise of a cleaned-up name while it is refused.
    expect(screen.queryByText(/Will be saved as/)).not.toBeInTheDocument()

    // Correcting the field clears the error; a real name is sent as typed.
    await userEvent.clear(name)
    await userEvent.type(name, 'shop.example.com')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ name: 'shop.example.com' }))
  })

  it('checks an address for an IP address asset', async () => {
    const { onSubmit } = open({ title: 'Add IP address', assetType: 'ip_address' })
    await userEvent.type(screen.getByLabelText(/Name/), '999.1.2.3 nonsense')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Enter an IPv4 or IPv6 address such as 192.0.2.10.'
    )
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('uses the sub-type: a website name is a web address', async () => {
    const { onSubmit } = open({ assetType: 'application', assetSubType: 'website' })
    await userEvent.type(screen.getByLabelText(/Name/), 'not a url')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Enter a web address such as https://app.example.com.'
    )
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('shows a refusal of the API on the field and stays open', async () => {
    const { onSubmit, onOpenChange } = open({ assetType: 'host' })
    onSubmit.mockResolvedValueOnce({
      fieldErrors: { name: 'Enter a host name such as example.com.' },
    })
    const name = screen.getByLabelText(/Name/)
    await userEvent.type(name, 'anything')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter a host name')
    expect(name).toHaveAttribute('aria-invalid', 'true')
    expect(onOpenChange).not.toHaveBeenCalledWith(false)
  })

  it('lets an edit keep a name a scanner reported', async () => {
    const asset = { id: 'a1', name: 'legacy name !!', type: 'domain' } as unknown as Asset
    const { onSubmit } = open({ title: 'Edit', asset })
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(onSubmit).toHaveBeenCalled()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})
