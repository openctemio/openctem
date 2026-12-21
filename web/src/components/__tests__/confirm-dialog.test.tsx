import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import {
  bulkTypeToConfirm,
  ConfirmDialog,
  ConfirmSample,
  irreversibleTypeToConfirm,
  reasonIsValid,
  typedTextMatches,
} from '../confirm-dialog'

function renderDialog(props: Partial<React.ComponentProps<typeof ConfirmDialog>> = {}) {
  const handleConfirm = props.handleConfirm ?? vi.fn()
  const onOpenChange = props.onOpenChange ?? vi.fn()
  render(
    <ConfirmDialog
      open
      onOpenChange={onOpenChange}
      title="Delete widget?"
      desc="The widget is deleted."
      confirmText="Delete"
      destructive
      {...props}
      handleConfirm={handleConfirm}
    />
  )
  return { handleConfirm, onOpenChange }
}

describe('ConfirmDialog', () => {
  it('is an alert dialog that focuses Cancel, so Enter on open cancels', async () => {
    const { handleConfirm, onOpenChange } = renderDialog()
    expect(screen.getByRole('alertdialog')).toBeInTheDocument()
    const cancel = screen.getByRole('button', { name: 'Cancel' })
    await waitFor(() => expect(cancel).toHaveFocus())
    await userEvent.keyboard('{Enter}')
    expect(handleConfirm).not.toHaveBeenCalled()
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('runs the action only from the confirm button', async () => {
    const { handleConfirm } = renderDialog()
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(handleConfirm).toHaveBeenCalledTimes(1)
  })

  it('keeps the confirm button disabled until the exact text is typed', async () => {
    const { handleConfirm } = renderDialog({ typeToConfirm: 'prod-sensor' })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    expect(confirm).toBeDisabled()
    const input = screen.getByLabelText(/Type\s*prod-sensor\s*to confirm/)
    await userEvent.type(input, 'prod-sens')
    expect(confirm).toBeDisabled()
    await userEvent.type(input, 'or{Enter}')
    // Enter in the field does not submit anything.
    expect(handleConfirm).not.toHaveBeenCalled()
    expect(confirm).toBeEnabled()
    await userEvent.click(confirm)
    expect(handleConfirm).toHaveBeenCalledTimes(1)
  })

  it('focuses the typed field when it asks for text, so Enter on open does nothing', async () => {
    const { handleConfirm, onOpenChange } = renderDialog({ typeToConfirm: 'prod-sensor' })
    const input = screen.getByLabelText(/Type\s*prod-sensor\s*to confirm/)
    await waitFor(() => expect(input).toHaveFocus())
    await userEvent.keyboard('{Enter}')
    expect(handleConfirm).not.toHaveBeenCalled()
    expect(onOpenChange).not.toHaveBeenCalled()
  })

  it('turns off autocapitalise and autocomplete on the typed field (phone keyboards)', () => {
    renderDialog({ typeToConfirm: 'prod-sensor' })
    const input = screen.getByLabelText(/Type\s*prod-sensor\s*to confirm/)
    expect(input).toHaveAttribute('autocapitalize', 'none')
    expect(input).toHaveAttribute('autocomplete', 'off')
    expect(input).toHaveAttribute('spellcheck', 'false')
  })

  it('disables both buttons while a returned promise runs, so a second click does nothing', async () => {
    let finish: () => void = () => {}
    const handleConfirm = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          finish = resolve
        })
    )
    const { onOpenChange } = renderDialog({ handleConfirm })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    await userEvent.click(confirm)
    expect(confirm).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled()
    await userEvent.click(confirm)
    await userEvent.keyboard('{Escape}')
    expect(handleConfirm).toHaveBeenCalledTimes(1)
    expect(onOpenChange).not.toHaveBeenCalledWith(false)
    finish()
    await waitFor(() => expect(confirm).toBeEnabled())
  })

  it('re-enables after a failed action so the user can retry or cancel', async () => {
    const handleConfirm = vi.fn(() => Promise.reject(new Error('boom')))
    renderDialog({ handleConfirm })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    await userEvent.click(confirm)
    await waitFor(() => expect(confirm).toBeEnabled())
  })

  it('isLoading disables the action', () => {
    renderDialog({ isLoading: true })
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled()
  })
})

describe('ConfirmDialog preview', () => {
  it('states what will change, with the count, before the action can run', () => {
    renderDialog({ preview: { summary: '12 findings become Accepted risk' } })
    expect(screen.getByTestId('confirm-preview')).toHaveTextContent(
      '12 findings become Accepted risk'
    )
  })

  it('lists five names and "and N more" for the rest', () => {
    const names = Array.from({ length: 12 }, (_, i) => `finding-${i + 1}`)
    renderDialog({ preview: { summary: '12 findings', names } })
    for (const n of names.slice(0, 5)) expect(screen.getByText(n)).toBeInTheDocument()
    expect(screen.queryByText('finding-6')).not.toBeInTheDocument()
    expect(screen.getByText('and 7 more')).toBeInTheDocument()
  })

  it('counts from total when the names are only the first page', () => {
    renderDialog({ preview: { summary: 'Many', names: ['a', 'b'], total: 40 } })
    expect(screen.getByText('and 38 more')).toBeInTheDocument()
  })

  it('draws nothing extra without a preview', () => {
    renderDialog()
    expect(screen.queryByTestId('confirm-preview')).not.toBeInTheDocument()
  })
})

describe('ConfirmDialog reason', () => {
  it('keeps the action disabled until a required reason has text, then passes it trimmed', async () => {
    const { handleConfirm } = renderDialog({ reason: { required: true } })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    const field = screen.getByLabelText('Reason')
    expect(field).toHaveAttribute('aria-required', 'true')
    expect(confirm).toBeDisabled()
    await userEvent.type(field, '   ')
    expect(confirm).toBeDisabled()
    await userEvent.type(field, ' decommissioned host ')
    expect(confirm).toBeEnabled()
    await userEvent.click(confirm)
    expect(handleConfirm).toHaveBeenCalledWith('decommissioned host')
  })

  // UX-088, UX-372: a confirm button that waits for a reason says so.
  it('says a reason is needed while the action is off, and stops saying it once typed', async () => {
    renderDialog({ reason: { required: true } })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    expect(screen.getByTestId('reason-needed')).toHaveTextContent('Type a reason to continue.')
    expect(confirm).toHaveAccessibleDescription('Type a reason to continue.')
    expect(screen.getByLabelText('Reason')).toHaveAccessibleDescription(
      'Type a reason to continue.'
    )
    await userEvent.type(screen.getByLabelText('Reason'), 'decommissioned host')
    expect(screen.queryByTestId('reason-needed')).not.toBeInTheDocument()
    expect(confirm).not.toHaveAccessibleDescription()
  })

  it('names the minimum length it waits for', async () => {
    renderDialog({ reason: { required: true, minLength: 10 } })
    expect(screen.getByTestId('reason-needed')).toHaveTextContent(
      'Type a reason of at least 10 characters to continue.'
    )
  })

  it('an optional reason shows no such hint', () => {
    renderDialog({ reason: {} })
    expect(screen.queryByTestId('reason-needed')).not.toBeInTheDocument()
  })

  it('honours a minimum length', async () => {
    renderDialog({ reason: { required: true, minLength: 10 } })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    await userEvent.type(screen.getByLabelText('Reason'), 'too short')
    expect(confirm).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Reason'), ' now long enough')
    expect(confirm).toBeEnabled()
  })

  it('an optional reason never blocks the action and says so', async () => {
    const { handleConfirm } = renderDialog({ reason: {} })
    expect(screen.getByText('(optional)')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(handleConfirm).toHaveBeenCalledWith('')
  })

  it('passes no argument when no reason is asked for, as before', async () => {
    const { handleConfirm } = renderDialog()
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(handleConfirm).toHaveBeenCalledWith()
  })

  it('forgets the reason when the dialog closes', async () => {
    const onOpenChange = vi.fn()
    const view = render(
      <ConfirmDialog
        open
        onOpenChange={onOpenChange}
        title="t"
        desc="d"
        handleConfirm={vi.fn()}
        reason={{ required: true }}
      />
    )
    await userEvent.type(screen.getByLabelText('Reason'), 'because')
    view.rerender(
      <ConfirmDialog
        open={false}
        onOpenChange={onOpenChange}
        title="t"
        desc="d"
        handleConfirm={vi.fn()}
        reason={{ required: true }}
      />
    )
    view.rerender(
      <ConfirmDialog
        open
        onOpenChange={onOpenChange}
        title="t"
        desc="d"
        handleConfirm={vi.fn()}
        reason={{ required: true }}
      />
    )
    expect(screen.getByLabelText('Reason')).toHaveValue('')
  })

  it('works together with typed confirmation: both must be satisfied', async () => {
    renderDialog({ reason: { required: true }, typeToConfirm: 'prod' })
    const confirm = screen.getByRole('button', { name: 'Delete' })
    await userEvent.type(screen.getByLabelText('Reason'), 'why')
    expect(confirm).toBeDisabled()
    await userEvent.type(screen.getByLabelText(/Type\s*prod\s*to confirm/), 'prod')
    expect(confirm).toBeEnabled()
  })
})

describe('reasonIsValid', () => {
  it('only constrains a required reason', () => {
    expect(reasonIsValid('', undefined)).toBe(true)
    expect(reasonIsValid('', {})).toBe(true)
    expect(reasonIsValid(' ', { required: true })).toBe(false)
    expect(reasonIsValid('x', { required: true })).toBe(true)
    expect(reasonIsValid('abc', { required: true, minLength: 4 })).toBe(false)
  })
})

describe('bulkTypeToConfirm', () => {
  it('asks to type the count only for large batches', () => {
    expect(bulkTypeToConfirm(1)).toBeUndefined()
    expect(bulkTypeToConfirm(9)).toBeUndefined()
    expect(bulkTypeToConfirm(10)).toBe('10')
    expect(bulkTypeToConfirm(250)).toBe('250')
  })
})

describe('typedTextMatches', () => {
  it('is case-sensitive and ignores surrounding spaces from a paste', () => {
    expect(typedTextMatches('prod-db', 'prod-db')).toBe(true)
    expect(typedTextMatches('  prod-db \n', 'prod-db')).toBe(true)
    expect(typedTextMatches('Prod-db', 'prod-db')).toBe(false)
    expect(typedTextMatches('prod-d', 'prod-db')).toBe(false)
  })

  it('treats composed and decomposed Unicode as the same text', () => {
    const composed = 'm\u00e1y-ch\u1ee7' // "máy-chủ" as an IME may compose it
    const decomposed = composed.normalize('NFD')
    expect(decomposed).not.toBe(composed)
    expect(typedTextMatches(decomposed, composed)).toBe(true)
  })

  it('accepts a decomposed name typed into the dialog', async () => {
    const { handleConfirm } = renderDialog({ typeToConfirm: 'm\u00e1y' })
    const input = screen.getByRole('textbox')
    await userEvent.type(input, 'm\u00e1y'.normalize('NFD'))
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(handleConfirm).toHaveBeenCalledTimes(1)
  })
})

describe('irreversibleTypeToConfirm', () => {
  it('asks for the name of a single item and the count of several', () => {
    expect(irreversibleTypeToConfirm(['web-01'])).toBe('web-01')
    expect(irreversibleTypeToConfirm(['a', 'b'])).toBe('2')
    expect(irreversibleTypeToConfirm(['a', 'b', 'c'])).toBe('3')
  })

  it('falls back to the count when the only item has no name', () => {
    expect(irreversibleTypeToConfirm([''])).toBe('1')
  })
})

describe('ConfirmSample', () => {
  it('lists the first five names and how many more there are', () => {
    render(<ConfirmSample names={['a', 'b', 'c', 'd', 'e', 'f', 'g']} />)
    expect(screen.getAllByRole('listitem')).toHaveLength(5)
    expect(screen.getByText('and 2 more')).toBeInTheDocument()
  })

  it('counts against the total when only a page of names is known', () => {
    render(<ConfirmSample names={['a', 'b']} total={40} />)
    expect(screen.getByText('and 38 more')).toBeInTheDocument()
  })

  it('says nothing more when every name is shown', () => {
    render(<ConfirmSample names={['a', 'b']} />)
    expect(screen.queryByText(/more/)).toBeNull()
  })
})

describe('ConfirmDialog consequences and the Audited mark', () => {
  it('lists the consequences inside the description', () => {
    renderDialog({ consequences: ['Sessions end', 'API keys suspended'] })
    const list = screen.getByTestId('confirm-consequences')
    expect(list.querySelectorAll('li')).toHaveLength(2)
    expect(screen.getByRole('alertdialog')).toHaveAccessibleDescription(
      expect.stringContaining('Sessions end')
    )
  })

  it('warns in development past three consequences and still shows them all', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    renderDialog({ consequences: ['a', 'b', 'c', 'd'] })
    expect(screen.getByTestId('confirm-consequences').querySelectorAll('li')).toHaveLength(4)
    expect(warn).toHaveBeenCalled()
    warn.mockRestore()
  })

  it('shows no mark and no list by default', () => {
    renderDialog()
    expect(screen.queryByTestId('confirm-audited')).toBeNull()
    expect(screen.queryByTestId('confirm-consequences')).toBeNull()
  })

  it('shows the Audited mark, with a custom tooltip read to screen readers', () => {
    renderDialog({ audited: 'Recorded in the admin audit log. Other administrators are e-mailed.' })
    const mark = screen.getByTestId('confirm-audited')
    expect(mark).toHaveTextContent('Audited')
    expect(mark).toHaveTextContent('Other administrators are e-mailed.')
  })
})
