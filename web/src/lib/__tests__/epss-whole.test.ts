import { describe, expect, it } from 'vitest'
import { formatEpssWhole } from '../epss'

describe('formatEpssWhole', () => {
  it.each([
    [0.0004, '<1%'],
    [0.004, '<1%'],
    [0.0096, '<1%'],
    [0.01, '1%'],
    [0.29, '29%'],
    [0.3141, '31%'],
    [0.996, '99%'],
    [0.9999, '99%'],
    [1, '100%'],
    [0, '0%'],
  ])('%s reads %s', (score, want) => {
    expect(formatEpssWhole(score)).toBe(want)
  })

  it('gives the placeholder when there is no value', () => {
    expect(formatEpssWhole(null)).toBe('—')
    expect(formatEpssWhole(undefined)).toBe('—')
    expect(formatEpssWhole(Number.NaN)).toBe('—')
  })
})
