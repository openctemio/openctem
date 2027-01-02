import { describe, expect, it } from 'vitest'
import { slaCountdown } from '../sla'

// 1 Jan 20:00 UTC is 2 Jan 03:00 in Asia/Ho_Chi_Minh.
const NOW = Date.parse('2027-01-01T20:00:00Z')

describe('slaCountdown in the organization time zone', () => {
  it('counts calendar days there, whatever the clock hours are', () => {
    // 5 Jan 16:00 UTC is 5 Jan 23:00 there: three days from 2 Jan.
    expect(slaCountdown('2027-01-05T16:00:00Z', NOW, 'Asia/Ho_Chi_Minh')).toEqual({
      overdue: false,
      unit: 'days',
      count: 3,
    })
    // The same instants in UTC are four days apart by date.
    expect(slaCountdown('2027-01-05T16:00:00Z', NOW, 'UTC')?.count).toBe(4)
  })

  it('keeps hours under two days', () => {
    expect(slaCountdown('2027-01-01T18:00:00Z', NOW, 'Asia/Ho_Chi_Minh')).toEqual({
      overdue: true,
      unit: 'hours',
      count: 2,
    })
  })
})
