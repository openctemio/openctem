import { useState } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { AIModelField, useAIModels, type AIModelsAnswer } from '../ai-model-field'

// Scenarios of server/docs/specs/ai-model-field.md.

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

let answers: ((a: AIModelsAnswer) => void)[] = []
const read = vi.fn(() => new Promise<AIModelsAnswer>((done) => answers.push(done)))
const answer = (a: AIModelsAnswer, n = answers.length - 1) => act(async () => answers[n](a))

function Form({ ready = true, start = '' }: { ready?: boolean; start?: string }) {
  const [address, setAddress] = useState('https://a.example.com')
  const [model, setModel] = useState(start)
  const models = useAIModels({ provider: 'p', base_url: address }, read, (name) =>
    setModel((was) => was || name)
  )
  return (
    <>
      <input aria-label="Address" value={address} onChange={(e) => setAddress(e.target.value)} />
      <AIModelField
        id="m"
        label="Model"
        value={model}
        onChange={setModel}
        models={models}
        ready={ready}
      />
    </>
  )
}
const field = () => screen.getByRole('combobox', { name: 'Model' })
const says = () => screen.getByRole('status').textContent
// jsdom has no layout: the popover takes its field for scrolled away and hides the list.
const HIDDEN = { hidden: true }
const rows = () => screen.queryAllByRole('option', HIDDEN).map((o) => o.textContent)
const again = () => screen.getByRole('button', { name: 'Load models again' })

describe('AIModelField', () => {
  beforeEach(() => {
    answers = []
    read.mockClear()
  })

  it('tells a refused list from a server without one', async () => {
    render(<Form />)
    await userEvent.click(field())
    await answer({ models: [], denied: true })
    expect(says()).toMatch(/This key may not list the models/)
    await userEvent.click(again())
    await answer({ models: [] })
    expect(says()).toMatch(/does not list its models/)
  })

  it('reads the names once when opened, and again with the button', async () => {
    render(<Form />)
    expect(read).not.toHaveBeenCalled()
    await userEvent.click(field())
    expect(says()).toBe('Loading models…')
    await userEvent.click(again())
    expect(read).toHaveBeenCalledTimes(1)
    await answer({ models: ['a', 'b'] })
    expect(says()).toBe('Models to choose from: 2.')
    await userEvent.click(field())
    expect(rows()).toEqual(['a', 'b'])
    expect(read).toHaveBeenCalledTimes(1)
    await userEvent.click(again())
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('reads nothing while the address is typed or the connection is not complete', async () => {
    const { unmount } = render(<Form />)
    await userEvent.type(screen.getByLabelText('Address'), '/v1')
    await userEvent.tab()
    expect(field()).toHaveFocus()
    expect(read).not.toHaveBeenCalled()
    unmount()
    render(<Form ready={false} />)
    await userEvent.click(field())
    expect(read).not.toHaveBeenCalled()
    expect(again()).toBeDisabled()
    expect(says()).toMatch(/Fill in the connection/)
  })

  it('fills in the only model and says so, but keeps what was typed meanwhile', async () => {
    const { unmount } = render(<Form />)
    await userEvent.click(field())
    await answer({ models: ['only'] })
    expect(field()).toHaveValue('only')
    expect(says()).toMatch(/one model, and it is filled in/)
    unmount()
    render(<Form />)
    await userEvent.click(field())
    await userEvent.type(field(), 'mine')
    await answer({ models: ['only'] })
    expect(field()).toHaveValue('mine')
    expect(says()).toMatch(/Not in the list/)
  })

  it.each([
    [{ models: [] }, /does not list its models/],
    [{ problem: 'The key was refused.' }, /^The key was refused\. You can still type the name\.$/],
  ])('says why there are no names, and takes a typed one', async (given, text) => {
    render(<Form />)
    await userEvent.click(field())
    await answer(given)
    expect(says()).toMatch(text)
    await userEvent.type(field(), 'mine')
    expect(field()).toHaveValue('mine')
    expect(field()).not.toBeInvalid()
    // Opening again does not try again by itself.
    await userEvent.keyboard('{ArrowDown}')
    expect(read).toHaveBeenCalledTimes(1)
  })

  it('never offers the names of another address, also when they come late', async () => {
    render(<Form />)
    await userEvent.click(field())
    await userEvent.type(screen.getByLabelText('Address'), '/other')
    await answer({ models: ['only'] })
    expect(field()).toHaveValue('')
    expect(says()).toBe('Choose from the list or type a name.')
    await userEvent.click(field())
    expect(rows()).toEqual([])
    expect(read).toHaveBeenCalledTimes(2)
    await answer({ models: ['x', 'y'] })
    expect(rows()).toEqual(['x', 'y'])
  })
})
