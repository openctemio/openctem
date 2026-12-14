/**
 * UX-385: Add asset keeps Create pressable. Pressing it with a required
 * field empty names that field under it and moves there, instead of a button
 * that sits disabled with no reason.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('../asset-risk-impact-notice', () => ({ AssetRiskImpactNotice: () => null }))
vi.mock('@/features/asset-groups/components/asset-group-select', () => ({
  AssetGroupSelect: () => null,
}))

import { AssetFormDialogShared } from '../asset-form-dialog-shared'
import type { FormFieldConfig } from '../../types/form-field.types'

const fields: FormFieldConfig[] = [
  { name: 'name', label: 'Name', type: 'text', required: true },
  { name: 'note', label: 'Note', type: 'textarea' },
]

function open(onSubmit = vi.fn(async (_data: Record<string, unknown>) => true)) {
  render(
    <AssetFormDialogShared
      open
      onOpenChange={() => {}}
      title="Add domain"
      fields={fields}
      onSubmit={onSubmit}
      isSubmitting={false}
    />
  )
  return onSubmit
}

describe('Add asset says what is missing', () => {
  it('keeps Create pressable on an empty form', () => {
    open()
    expect(screen.getByRole('button', { name: 'Create' })).toBeEnabled()
  })

  it('names the missing field under it, moves there and sends nothing', async () => {
    const onSubmit = open()
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(onSubmit).not.toHaveBeenCalled()
    const name = screen.getByLabelText(/^Name/)
    expect(name).toHaveAttribute('aria-invalid', 'true')
    expect(name).toHaveAccessibleDescription('Name is required')
    expect(screen.getByRole('alert')).toHaveTextContent('Name is required')
    await waitFor(() => expect(name).toHaveFocus())
    // A field that is not required is left alone.
    expect(screen.getByLabelText(/^Note/)).not.toHaveAttribute('aria-invalid')
  })

  it('drops the message once the field is filled, then sends', async () => {
    const onSubmit = open()
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    await userEvent.type(screen.getByLabelText(/^Name/), 'shop.example.com')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(onSubmit).toHaveBeenCalledTimes(1)
    expect(onSubmit.mock.calls[0][0]).toMatchObject({ name: 'shop.example.com' })
  })
})
