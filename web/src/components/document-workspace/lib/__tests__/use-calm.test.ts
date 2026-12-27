import { renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { LARGE_TEXT, useCalm } from '../use-calm'

describe('useCalm', () => {
  beforeEach(() => void vi.useFakeTimers())
  afterEach(() => void vi.useRealTimers())
  const large = 'x'.repeat(LARGE_TEXT)

  it('passes a short text on at once and a large one when typing pauses, only the last', () => {
    const put = vi.fn()
    const { result } = renderHook(() => useCalm(put, 'a'))
    result.current('short')
    expect(put.mock.calls).toEqual([['short']])
    result.current(large)
    result.current(large + 'y')
    expect(put).toHaveBeenCalledOnce()
    vi.runAllTimers()
    expect(put.mock.calls).toEqual([['short'], [large + 'y']])
  })

  it('a short text is not overwritten by the large one before it', () => {
    const put = vi.fn()
    const { result } = renderHook(() => useCalm(put, 'a'))
    result.current(large)
    result.current('')
    vi.runAllTimers()
    expect(put.mock.calls).toEqual([['']])
  })

  it('drops the text of a document that is no longer shown', () => {
    const put = vi.fn()
    const { result, rerender } = renderHook(({ key }) => useCalm(put, key), {
      initialProps: { key: 'a' },
    })
    result.current(large)
    rerender({ key: 'b' })
    vi.runAllTimers()
    expect(put).not.toHaveBeenCalled()
  })
})
