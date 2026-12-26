import { describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { useShownErrors } from '../use-shown-errors'

// R9 of server/docs/specs/ai-model-field.md. jsdom has no layout: that the button
// is hit in a browser is checked by web/e2e/specs/76-ai-own-provider.spec.ts.

const pressed = vi.fn()
function Form() {
  const errors = useShownErrors()
  return (
    <>
      <div {...errors.watch('address')}>
        <input aria-label="Address" />
        {errors.shown('address') && <p>Enter the address.</p>}
      </div>
      <button onClick={pressed}>Test</button>
      <button onClick={errors.reset}>Discard</button>
    </>
  )
}
const line = () => screen.queryByText('Enter the address.')

describe('useShownErrors', () => {
  it('shows the line at once when the field is left with the keyboard', async () => {
    render(<Form />)
    await userEvent.click(screen.getByLabelText('Address'))
    await userEvent.tab()
    expect(line()).toBeInTheDocument()
  })

  it.each([
    ['a mouse', ['pointerDown', 'mouseDown', 'blur', 'pointerUp', 'mouseUp', 'click']],
    ['a finger', ['pointerDown', 'pointerUp', 'mouseDown', 'blur', 'mouseUp', 'click']],
  ] as const)('waits until the press is over: %s', async (_, events) => {
    render(<Form />)
    const field = screen.getByLabelText('Address')
    const button = screen.getByRole('button', { name: 'Test' })
    pressed.mockClear()
    field.focus()
    for (const e of events) {
      if (e === 'blur') act(() => button.focus())
      else fireEvent[e](button)
      expect(line(), e).not.toBeInTheDocument()
    }
    expect(pressed).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(line()).toBeInTheDocument())
  })

  it('shows it after a press that became a scroll or a drag', async () => {
    render(<Form />)
    const button = screen.getByRole('button', { name: 'Test' })
    screen.getByLabelText('Address').focus()
    fireEvent.pointerDown(button)
    act(() => button.focus())
    expect(line()).not.toBeInTheDocument()
    fireEvent.pointerCancel(button)
    await waitFor(() => expect(line()).toBeInTheDocument())
  })

  it('stays away when the press discards the form', async () => {
    render(<Form />)
    screen.getByLabelText('Address').focus()
    await userEvent.click(screen.getByRole('button', { name: 'Discard' }))
    await new Promise((done) => setTimeout(done, 20))
    expect(line()).not.toBeInTheDocument()
  })
})
