/**
 * UX-393: the finding page's Mark fix applied (and Resolve) keep Save
 * pressable. Pressing it without a note says what is missing under the note
 * and moves there; the severity change dialog does the same for its reason.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { StatusNoteDialog } from '../status-note-dialog'
import { SeverityChangeDialog } from '../severity-change-dialog'

describe('the status note dialog says what is missing', () => {
  it('keeps Save pressable and asks for the note under its field', async () => {
    const onConfirm = vi.fn()
    render(
      <StatusNoteDialog status="fix_applied" open onOpenChange={() => {}} onConfirm={onConfirm} />
    )
    const save = screen.getByRole('button', { name: 'Save' })
    expect(save).toBeEnabled()
    await userEvent.click(save)
    expect(onConfirm).not.toHaveBeenCalled()
    const note = screen.getByLabelText('Note (required)')
    expect(screen.getByRole('alert')).toHaveTextContent('Say what was changed.')
    expect(note).toHaveAttribute('aria-invalid', 'true')
    expect(note).toHaveFocus()

    // Typing clears the message; Save then sends the trimmed note.
    await userEvent.type(note, '  Upgraded the library  ')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await userEvent.click(save)
    expect(onConfirm).toHaveBeenCalledWith('Upgraded the library')
  })

  it('asks how the fix was verified for a resolve', async () => {
    render(<StatusNoteDialog status="resolved" open onOpenChange={() => {}} onConfirm={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Say how the fix was verified.')
  })

  it('the severity change asks for its reason the same way', async () => {
    const onConfirm = vi.fn()
    render(
      <SeverityChangeDialog
        open
        from="high"
        to="low"
        onOpenChange={() => {}}
        onConfirm={onConfirm}
      />
    )
    const confirm = screen.getByRole('button', { name: 'Change severity' })
    expect(confirm).toBeEnabled()
    await userEvent.click(confirm)
    expect(onConfirm).not.toHaveBeenCalled()
    expect(screen.getByRole('alert')).toHaveTextContent('Say why the severity changes.')
    expect(screen.getByLabelText('Reason (required)')).toHaveFocus()
  })
})
