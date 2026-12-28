import { useState } from 'react'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'

import { PasswordInput } from '../password-input'

// server/docs/specs/sign-in-with-the-right-password.md, R5 and R6.
function Field({ choosing, refused }: { choosing?: boolean; refused?: boolean }) {
  const [value, setValue] = useState('')
  return (
    <PasswordInput
      aria-label="Password"
      choosing={choosing}
      refused={refused}
      value={value}
      onChange={(e) => setValue(e.target.value)}
    />
  )
}
const field = () => screen.getByLabelText('Password')
const LETTERS = /accented or other non-English letters/
const SPACE = /starts or ends with a space/

describe('PasswordInput hints', () => {
  it('warns about letters outside ASCII where a password is chosen, in both Unicode forms', () => {
    render(<Field choosing />)
    for (const value of ['Mật khẩu 2026', 'Mật khẩu 2026'.normalize('NFD')]) {
      fireEvent.change(field(), { target: { value } })
      expect(screen.getByRole('status')).toHaveTextContent(LETTERS)
      // Never the letters themselves.
      expect(screen.getByRole('status')).not.toHaveTextContent('ậ')
    }
    fireEvent.change(field(), { target: { value: 'Mat-khau_2026!~' } })
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })

  it('warns about a space at the start or the end, not inside', () => {
    render(<Field choosing />)
    for (const value of [' Mat-khau', 'Mat-khau ']) {
      fireEvent.change(field(), { target: { value } })
      expect(screen.getByRole('status')).toHaveTextContent(SPACE)
    }
    fireEvent.change(field(), { target: { value: 'Mat khau 2026' } })
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })

  it('says nothing about letters or spaces where an existing password is typed', () => {
    render(<Field />)
    fireEvent.change(field(), { target: { value: ' Mật khẩu ' } })
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })

  it('gives the same hints about a password that was refused, and nothing about plain letters', () => {
    render(<Field refused />)
    fireEvent.change(field(), { target: { value: 'Mat-khau ' } })
    expect(screen.getByRole('status')).toHaveTextContent(SPACE)
    fireEvent.change(field(), { target: { value: 'Mật khẩu 2026'.normalize('NFD') } })
    expect(screen.getByRole('status')).toHaveTextContent(LETTERS)
    fireEvent.change(field(), { target: { value: 'Mat-khau_2026!~' } })
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })

  it('leaves out a line break, as the browser does, where a password is chosen and where it is typed', () => {
    for (const choosing of [true, false]) {
      const { unmount } = render(<Field choosing={choosing} />)
      for (const value of ['Mat-khau_2026\n', 'Mat-khau_2026\r\n']) {
        fireEvent.change(field(), { target: { value } })
        expect(field()).toHaveValue('Mat-khau_2026')
      }
      unmount()
    }
  })

  it('shows Caps Lock while it is on and the field has the focus', async () => {
    const user = userEvent.setup()
    render(<Field />)
    await user.click(field())
    await user.keyboard('a')
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
    await user.keyboard('{CapsLock}b')
    expect(screen.getByRole('status')).toHaveTextContent('Caps Lock is on.')
    await user.keyboard('{CapsLock}c')
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
    await user.keyboard('{CapsLock}d')
    await user.tab()
    await user.tab()
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })
})
