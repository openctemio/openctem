import { useState, type ComponentProps } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createEvent, fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderToString } from 'react-dom/server'

import { SecretField } from '../secret-field'

const browserHidesText = (yes: boolean) => vi.stubGlobal('CSS', { supports: () => yes })
const HIDDEN = '[-webkit-text-security:disc]'
const SPOKEN = 'Hidden on screen. A screen reader may read it.'

function Held(p: Partial<ComponentProps<typeof SecretField>> & { first?: string }) {
  const { first = '', ...rest } = p
  const [v, setV] = useState(first)
  return (
    <>
      <SecretField aria-label="Token" {...rest} value={v} onChange={(e) => setV(e.target.value)} />
      <output>{v.length}</output>
      <button>Elsewhere</button>
    </>
  )
}
const field = () => screen.getByLabelText('Token')
const show = () => screen.getByRole('button', { name: 'Show value' })

beforeEach(() => browserHidesText(true))
afterEach(() => vi.unstubAllGlobals())

describe('SecretField in a browser that can hide text', () => {
  it('hides the text without being a password field, and turns typing help off', () => {
    render(<Held />)
    expect(field()).toHaveAttribute('type', 'text')
    expect(field()).toHaveClass(HIDDEN)
    expect(field()).toHaveAttribute('autocomplete', 'off')
    expect(field()).toHaveAttribute('spellcheck', 'false')
    expect(field()).toHaveAttribute('autocorrect', 'off')
    expect(field()).toHaveAttribute('autocapitalize', 'none')
  })

  it('cannot be typed into before the browser has decided how to hide it', () => {
    const html = renderToString(<SecretField aria-label="Token" />)
    expect(html).toMatch(/<input[^>]*readonly=""/i)
    render(<Held />)
    expect(field()).not.toHaveAttribute('readonly')
  })

  it('says in the description that a screen reader may read it, beside other descriptions', () => {
    render(
      <>
        <p id="hint">From your provider</p>
        <Held aria-describedby="hint" />
      </>
    )
    expect(field()).toHaveAccessibleDescription(`From your provider ${SPOKEN}`)
    expect(screen.getByText(SPOKEN)).toHaveClass('sr-only')
  })

  it('says on screen that the value is visible while it is shown', async () => {
    render(<Held first="abc" />)
    await userEvent.click(show())
    expect(field()).not.toHaveClass(HIDDEN)
    const note = screen.getByText('Visible on screen until you leave the field.')
    expect(note).not.toHaveClass('sr-only')
    expect(field()).toHaveAccessibleDescription(note.textContent!)
  })

  it('hides the value again when the field is left', async () => {
    render(<Held first="abc" />)
    await userEvent.click(show())
    expect(field()).toHaveFocus()
    await userEvent.click(screen.getByRole('button', { name: 'Elsewhere' }))
    expect(field()).toHaveClass(HIDDEN)
  })

  it('hides the value again when the page is no longer visible', async () => {
    render(<Held first="abc" />)
    await userEvent.click(show())
    const spy = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden')
    fireEvent(document, new Event('visibilitychange'))
    expect(field()).toHaveClass(HIDDEN)
    expect(field()).toHaveValue('abc')
    spy.mockRestore()
  })

  it('is hidden at every opening', async () => {
    const { unmount } = render(<Held first="abc" />)
    await userEvent.click(show())
    unmount()
    render(<Held first="abc" />)
    expect(field()).toHaveClass(HIDDEN)
  })

  it('empties itself and the form when the page is left', () => {
    render(<Held first="abc" />)
    fireEvent(window, new Event('pagehide'))
    expect(field()).toHaveValue('')
    expect(document.querySelector('output')).toHaveTextContent('0')
  })

  it('empties the element when it is taken away', () => {
    const { unmount } = render(<SecretField aria-label="Token" defaultValue="abc" />)
    const el = field() as HTMLInputElement
    unmount()
    expect(el.value).toBe('')
  })

  it.each(['copy', 'cut'] as const)('does not let hidden text be taken with %s', async (kind) => {
    render(<Held first="abc" />)
    const hidden = createEvent[kind](field())
    fireEvent(field(), hidden)
    expect(hidden.defaultPrevented).toBe(true)
    await userEvent.click(show())
    const shown = createEvent[kind](field())
    fireEvent(field(), shown)
    expect(shown.defaultPrevented).toBe(false)
  })
})

describe('SecretField in a browser that cannot hide text', () => {
  beforeEach(() => browserHidesText(false))

  it('is a password field from the first moment', async () => {
    const seen: string[] = []
    render(<Held ref={(el) => void (el && seen.push(el.type))} />)
    expect(seen).toEqual(['password'])
    expect(field()).toHaveAttribute('type', 'password')
    expect(field()).not.toHaveAccessibleDescription()
    await userEvent.type(field(), 'abc')
    await userEvent.click(show())
    expect(field()).toHaveAttribute('type', 'text')
    await userEvent.click(screen.getByRole('button', { name: 'Elsewhere' }))
    expect(field()).toHaveAttribute('type', 'password')
  })
})

describe('a character outside plain ASCII', () => {
  it('is reported by position only, and does not stop anything', () => {
    render(<Held first="sk-tôken" />)
    const warning = screen.getByText(/Character 5 /)
    expect(warning).not.toHaveTextContent('ô')
    expect(warning).not.toHaveTextContent('sk-')
    expect(field()).not.toHaveAttribute('aria-invalid')
    expect(field()).toHaveValue('sk-tôken')
  })

  it('counts characters, not code units', () => {
    render(<Held first="😀é" />)
    expect(screen.getByText(/Character 1 /)).toBeInTheDocument()
  })

  it('goes away with the character', async () => {
    render(<Held first="é" />)
    await userEvent.clear(field())
    await userEvent.type(field(), 'sk-ok_1~')
    expect(screen.queryByText(/^Character \d/)).toBeNull()
  })

  it('works for a field that keeps its own value', async () => {
    render(<SecretField aria-label="Token" />)
    await userEvent.type(field(), 'ab')
    expect(screen.queryByText(/^Character \d/)).toBeNull()
    await userEvent.type(field(), 'é')
    expect(screen.getByText(/Character 3 /)).toBeInTheDocument()
  })
})

describe('a form with a password of a person', () => {
  it.each(['current-password', 'new-password'])('is refused (%s)', (value) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(() =>
      render(
        <form>
          <input type="password" autoComplete={value} />
          <SecretField aria-label="Token" />
        </form>
      )
    ).toThrow(/separate forms/)
  })

  it('is fine in a form of its own', () => {
    render(
      <>
        <form>
          <input type="password" autoComplete="current-password" />
        </form>
        <form>
          <SecretField aria-label="Token" />
        </form>
      </>
    )
    expect(field()).toBeInTheDocument()
  })
})
