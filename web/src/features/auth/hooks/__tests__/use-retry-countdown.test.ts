import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { useRetryCountdown } from '../use-retry-countdown'

describe('useRetryCountdown', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it('counts down the time the server named, then frees the button', () => {
    const { result } = renderHook(() => useRetryCountdown())
    expect(result.current.secondsLeft).toBe(0)
    act(() => result.current.start('3'))
    expect(result.current.secondsLeft).toBe(3)
    act(() => {
      vi.advanceTimersByTime(2000)
    })
    expect(result.current.secondsLeft).toBe(1)
    act(() => {
      vi.advanceTimersByTime(2000)
    })
    expect(result.current.secondsLeft).toBe(0)
  })

  it('without a retry time nothing waits', () => {
    const { result } = renderHook(() => useRetryCountdown())
    act(() => result.current.start(undefined))
    expect(result.current.secondsLeft).toBe(0)
  })
})
