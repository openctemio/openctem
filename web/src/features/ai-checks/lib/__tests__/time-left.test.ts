import { renderHook } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { useTranslation } from '@/context/i18n-provider'
import { roughTime } from '../time-left'

describe('roughTime', () => {
  it.each([
    [null, 'Not known yet'],
    [undefined, 'Not known yet'],
    [NaN, 'Not known yet'],
    [-1, 'Not known yet'],
    [0, 'About 5 minutes'],
    [301, 'About 10 minutes'],
    [3_599, 'About 1 hour'],
    [32_400, 'About 9 hours'],
    [180_000, 'About 50 hours'],
  ])('%s: %s', (seconds, text) => {
    const { result } = renderHook(() => useTranslation())
    expect(roughTime(result.current.t, seconds)).toBe(text)
  })
})
