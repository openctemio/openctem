import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ReasonConfirmDialog } from '../reason-confirm-dialog'
import { SelfApproveDialog } from '../self-approve-dialog'

describe('ReasonConfirmDialog', () => {
  it('asks for a reason only: no authenticator-only code field', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    render(
      <ReasonConfirmDialog
        open
        onOpenChange={vi.fn()}
        title="Approve"
        description="d"
        reasonLabel="Why?"
        submitLabel="Go"
        onSubmit={onSubmit}
        errorMessage={() => 'failed'}
      />
    )
    expect(screen.queryByLabelText(/authenticator/i)).toBeNull()
    expect(screen.getByText(/passkey or security key/i)).toBeInTheDocument()
    const go = screen.getByRole('button', { name: 'Go' })
    expect(go).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Why?'), '  one owner  ')
    await userEvent.click(go)
    expect(onSubmit).toHaveBeenCalledWith('one owner')
  })

  it('shows a refusal in the dialog and lets the person retry', async () => {
    const onSubmit = vi.fn().mockRejectedValue(new Error('no'))
    render(
      <ReasonConfirmDialog
        open
        onOpenChange={vi.fn()}
        title="Approve"
        description="d"
        reasonLabel="Why?"
        submitLabel="Go"
        onSubmit={onSubmit}
        errorMessage={() => 'The approval was refused'}
      />
    )
    await userEvent.type(screen.getByLabelText('Why?'), 'r')
    await userEvent.click(screen.getByRole('button', { name: 'Go' }))
    expect(await screen.findByText('The approval was refused')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Go' })).toBeEnabled()
  })
})

describe('SelfApproveDialog', () => {
  it('sends the reason alone and closes (suppression rules, exposure dispositions)', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    const onOpenChange = vi.fn()
    render(
      <SelfApproveDialog open onOpenChange={onOpenChange} subject="Rule A" onSubmit={onSubmit} />
    )
    expect(screen.queryByLabelText(/authenticator/i)).toBeNull()
    await userEvent.type(screen.getByLabelText(/second person/i), 'sole owner')
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(onSubmit).toHaveBeenCalledWith('sole owner')
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })
})
