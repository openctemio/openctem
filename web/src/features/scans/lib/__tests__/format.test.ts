import { describe, expect, it } from 'vitest'

import { formatScanDate, formatScanDuration, scanSuccessRate } from '../format'

describe('scan formatting', () => {
  it('formats durations in the largest two units', () => {
    expect(formatScanDuration(undefined)).toBe('-')
    expect(formatScanDuration(42_000)).toBe('42s')
    expect(formatScanDuration(192_000)).toBe('3m 12s')
    expect(formatScanDuration(3_900_000)).toBe('1h 5m')
    // A far deadline: years and days, never "640500h 15m".
    expect(formatScanDuration(640500.25 * 3_600_000)).toBe('73y 42d')
  })

  it('shows a dash without a date', () => {
    expect(formatScanDate(undefined)).toBe('-')
    expect(formatScanDate('2026-10-02T15:41:00Z')).toMatch(/Oct 2/)
  })
})

describe('scanSuccessRate', () => {
  it('is null until three runs settled (not 0%)', () => {
    expect(scanSuccessRate({ successful_runs: 0, failed_runs: 0 })).toBeNull()
    expect(scanSuccessRate({ successful_runs: 1, failed_runs: 1 })).toBeNull()
  })
  it('divides by settled runs, not by every run started', () => {
    // 4 failures and nothing else is 0%, never a high rate.
    expect(scanSuccessRate({ successful_runs: 0, failed_runs: 4 })).toBe(0)
    expect(scanSuccessRate({ successful_runs: 3, failed_runs: 1 })).toBe(75)
    expect(scanSuccessRate({ successful_runs: 2, failed_runs: 1 })).toBeCloseTo(66.67, 2)
    expect(scanSuccessRate({ successful_runs: 5, failed_runs: 0 })).toBe(100)
  })
  it('counts a partial run (coverage gaps) as a success, not a failure', () => {
    expect(scanSuccessRate({ successful_runs: 3, failed_runs: 0, partial_runs: 1 })).toBe(100)
    expect(scanSuccessRate({ successful_runs: 0, failed_runs: 0, partial_runs: 3 })).toBe(100)
    expect(scanSuccessRate({ successful_runs: 0, failed_runs: 1, partial_runs: 3 })).toBe(75)
  })
})
