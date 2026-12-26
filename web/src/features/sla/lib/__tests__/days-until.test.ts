import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { agingBucketFor, daysUntil } from '../sla'

/** Local time of the viewer, whatever the zone of the machine. */
const local = (d: number, h: number, m = 0) => new Date(2026, 11, d, h, m).toISOString()

describe('daysUntil', () => {
  beforeEach(() => vi.useFakeTimers({ now: new Date(2026, 11, 26, 15, 0) }))
  afterEach(() => vi.useRealTimers())

  it('counts days of the calendar, not steps of 24 hours', () => {
    expect(daysUntil(local(27, 2, 5))).toBe(1)
    expect(daysUntil(local(26, 23, 59))).toBe(0)
    expect(daysUntil(local(28, 1))).toBe(2)
    expect(daysUntil(local(25, 23, 59))).toBe(-1)
    expect(daysUntil('nonsense')).toBeNull()
  })

  it('a deadline that passed earlier today is overdue', () => {
    expect(agingBucketFor(local(26, 9))).not.toBeNull()
    expect(agingBucketFor(local(26, 18))).toBeNull()
  })
})
