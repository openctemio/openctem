import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

import { SettingsEditRow } from '../settings-fields'

function setup(onSave = vi.fn().mockResolvedValue(undefined), props = {}) {
  render(
    <SettingsEditRow
      label="Full name"
      value="An Nguyen"
      emptyText="Not set"
      onSave={onSave}
      {...props}
    />
  )
  return onSave
}

describe('SettingsEditRow', () => {
  it('reads first: the value and an Edit button named for the field', () => {
    setup()
    expect(screen.getByText('An Nguyen')).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(screen.getByRole('button', { name: 'Edit Full name' })).toBeInTheDocument()
  })

  it('says the value is not set and offers Add', () => {
    setup(undefined, { value: '' })
    expect(screen.getByText('Not set')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add Full name' })).toBeInTheDocument()
  })

  it('Edit opens the field in the row, focused, with Save and Cancel', async () => {
    setup()
    await userEvent.click(screen.getByRole('button', { name: 'Edit Full name' }))
    const input = screen.getByRole('textbox', { name: 'Full name' })
    expect(input).toHaveFocus()
    const save = screen.getByRole('button', { name: 'Save' })
    const cancel = screen.getByRole('button', { name: 'Cancel' })
    expect(save.parentElement).toBe(cancel.parentElement)
  })

  it('Enter saves the new value and returns to reading', async () => {
    const onSave = setup()
    await userEvent.click(screen.getByRole('button', { name: 'Edit Full name' }))
    await userEvent.clear(screen.getByRole('textbox', { name: 'Full name' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Full name' }), 'Binh Tran{Enter}')
    await waitFor(() => expect(onSave).toHaveBeenCalledWith('Binh Tran'))
    await waitFor(() => expect(screen.queryByRole('textbox')).toBeNull())
    // The row gives the focus back in a timer, after it has rendered again.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Edit Full name' })).toHaveFocus()
    )
  })

  it('Escape cancels, keeps the old value and returns focus to Edit', async () => {
    const onSave = setup()
    await userEvent.click(screen.getByRole('button', { name: 'Edit Full name' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Full name' }), 'zzz{Escape}')
    expect(onSave).not.toHaveBeenCalled()
    expect(screen.getByText('An Nguyen')).toBeInTheDocument()
    // The row gives the focus back in a timer, after it has rendered again.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Edit Full name' })).toHaveFocus()
    )
  })

  it('a failed save stays open with the error under the field', async () => {
    const onSave = vi.fn().mockRejectedValue(new Error('Name is too long'))
    setup(onSave)
    await userEvent.click(screen.getByRole('button', { name: 'Edit Full name' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Full name' }), '!{Enter}')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Name is too long')
    const input = screen.getByRole('textbox', { name: 'Full name' })
    expect(input).toHaveAccessibleDescription(/Name is too long/)
    expect(input).toHaveAttribute('aria-invalid', 'true')
  })

  it('has no Edit when the value is managed elsewhere, and says by whom', () => {
    setup(undefined, { readOnlyNote: 'Managed by Google' })
    expect(screen.queryByRole('button', { name: /Edit/ })).toBeNull()
    expect(screen.getByText('Managed by Google')).toBeInTheDocument()
  })

  it('keeps a very long value on one line with its full text as a title', () => {
    const long = 'A'.repeat(200)
    setup(undefined, { value: long })
    expect(screen.getByText(long)).toHaveAttribute('title', long)
  })
})
