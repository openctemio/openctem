import { useState } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { SuggestInput } from '../suggest-input'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const OPTIONS = ['org/large', 'org/small', 'tiny']

function Field({ start = '', onOpen }: { start?: string; onOpen?: () => void }) {
  const [value, setValue] = useState(start)
  return (
    <>
      <SuggestInput
        aria-label="Model"
        value={value}
        onValueChange={setValue}
        options={OPTIONS}
        listLabel="Models"
        toggleLabel="Show models"
        onOpen={onOpen}
      />
      <button type="button">Next</button>
    </>
  )
}
const field = () => screen.getByRole('combobox', { name: 'Model' })
// jsdom has no layout: the popover takes its field for scrolled away and hides the list.
const HIDDEN = { hidden: true }
const rows = () => screen.queryAllByRole('option', HIDDEN).map((o) => o.textContent)

describe('SuggestInput', () => {
  it('opens with the arrow down, moves with the arrows, takes a row with Enter', async () => {
    const onOpen = vi.fn()
    render(<Field onOpen={onOpen} />)
    await userEvent.tab()
    expect(field()).toHaveFocus()
    expect(field()).toHaveAttribute('aria-expanded', 'false')
    expect(onOpen).not.toHaveBeenCalled()
    await userEvent.keyboard('{ArrowDown}')
    expect(onOpen).toHaveBeenCalledTimes(1)
    expect(field()).toHaveAttribute('aria-controls', screen.getByRole('listbox', HIDDEN).id)
    expect(field()).not.toHaveAttribute('aria-activedescendant')
    await userEvent.keyboard('{ArrowDown}{ArrowDown}')
    const chosen = screen.getByRole('option', { selected: true, ...HIDDEN })
    expect(chosen).toHaveTextContent('org/small')
    expect(field()).toHaveAttribute('aria-activedescendant', chosen.id)
    await userEvent.keyboard('{Enter}')
    expect(field()).toHaveValue('org/small')
    expect(field()).toHaveFocus()
    expect(rows()).toEqual([])
  })

  it('Enter keeps what is typed when no row was chosen', async () => {
    render(<Field />)
    await userEvent.type(field(), 'org{Enter}')
    expect(field()).toHaveValue('org')
    expect(rows()).toEqual([])
  })

  it('searches while typing, and shows everything when opened on a value', async () => {
    render(<Field start="tiny" />)
    await userEvent.click(field())
    expect(rows()).toEqual(OPTIONS)
    await userEvent.clear(field())
    await userEvent.type(field(), 'SMALL org')
    expect(rows()).toEqual(['org/small'])
    await userEvent.type(field(), 'x')
    expect(rows()).toEqual([])
    expect(field()).toHaveValue('SMALL orgx')
  })

  it('Escape closes the list and keeps the text; leaving the field closes it too', async () => {
    render(<Field />)
    await userEvent.type(field(), 'org')
    await userEvent.keyboard('{Escape}')
    expect(rows()).toEqual([])
    expect(field()).toHaveValue('org')
    await userEvent.keyboard('{ArrowDown}')
    expect(rows()).toEqual(OPTIONS)
    await userEvent.tab()
    expect(rows()).toEqual([])
    expect(screen.getByRole('button', { name: 'Next' })).toHaveFocus()
  })

  it('opens and closes with its button', async () => {
    render(<Field />)
    const button = screen.getByRole('button', { name: 'Show models' })
    await userEvent.click(button)
    expect(rows()).toEqual(OPTIONS)
    fireEvent.click(screen.getByText('tiny'))
    expect(field()).toHaveValue('tiny')
    await userEvent.click(button)
    await userEvent.click(button)
    expect(rows()).toEqual([])
  })
})
