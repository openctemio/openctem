import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, fireEvent } from '@testing-library/react'
import { TagInput } from '../tag-input'

describe('TagInput blur timer', () => {
  afterEach(() => vi.useRealTimers())

  it('clears the pending blur timer when unmounted inside the 150 ms window', () => {
    vi.useFakeTimers()
    const { container, unmount } = render(
      <TagInput value={[]} onChange={() => {}} suggestions={['a']} />
    )
    const input = container.querySelector('input') as HTMLInputElement
    fireEvent.focus(input)
    fireEvent.blur(input)
    expect(vi.getTimerCount()).toBe(1)
    unmount()
    expect(vi.getTimerCount()).toBe(0)
    expect(() => vi.advanceTimersByTime(200)).not.toThrow()
  })
})

// UX-167: a value typed without Enter is added when the field loses focus
// (opt-in), instead of being silently left out of the form.
describe('TagInput commitOnBlur', () => {
  it('adds the typed value on blur when asked to, and not otherwise', () => {
    const onChange = vi.fn()
    const { container, rerender } = render(<TagInput value={[]} onChange={onChange} commitOnBlur />)
    const input = container.querySelector('input') as HTMLInputElement
    fireEvent.change(input, { target: { value: 'example-org' } })
    fireEvent.blur(input)
    expect(onChange).toHaveBeenCalledWith(['example-org'])

    onChange.mockReset()
    rerender(<TagInput value={[]} onChange={onChange} />)
    const plain = container.querySelector('input') as HTMLInputElement
    fireEvent.change(plain, { target: { value: 'other-org' } })
    fireEvent.blur(plain)
    expect(onChange).not.toHaveBeenCalled()
  })
})
