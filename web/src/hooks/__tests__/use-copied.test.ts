import { act, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useCopied } from '@/hooks/use-copied'

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
})

const wait = (ms: number) => act(() => void vi.advanceTimersByTime(ms))

describe('useCopied', () => {
  it('says copied and resets after the given time', () => {
    const { result } = renderHook(() => useCopied(1500))
    expect(result.current.copied).toBe(false)
    expect(result.current.copiedKey).toBeNull()

    act(() => result.current.markCopied())
    expect(result.current.copied).toBe(true)

    wait(1499)
    expect(result.current.copied).toBe(true)
    wait(1)
    expect(result.current.copied).toBe(false)
  })

  it('starts the time again on a second copy', () => {
    const { result } = renderHook(() => useCopied(1500))
    act(() => result.current.markCopied())
    wait(1000)
    act(() => result.current.markCopied())
    wait(1000)
    expect(result.current.copied).toBe(true)
    wait(500)
    expect(result.current.copied).toBe(false)
  })

  it('keeps the key of the last thing copied', () => {
    const { result } = renderHook(() => useCopied(2000))
    act(() => result.current.markCopied('first'))
    wait(1500)
    act(() => result.current.markCopied('second'))
    wait(1500)
    expect(result.current.copiedKey).toBe('second')
    wait(500)
    expect(result.current.copiedKey).toBeNull()
  })

  it('leaves no timer behind after unmount', () => {
    const { result, unmount } = renderHook(() => useCopied(1500))
    act(() => result.current.markCopied())
    expect(vi.getTimerCount()).toBe(1)
    unmount()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('starts no timer when the copy finishes after unmount', () => {
    const { result, unmount } = renderHook(() => useCopied(1500))
    const { markCopied } = result.current
    unmount()
    act(() => markCopied())
    expect(vi.getTimerCount()).toBe(0)
  })
})
