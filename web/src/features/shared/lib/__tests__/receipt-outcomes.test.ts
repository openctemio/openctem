import { describe, expect, it } from 'vitest'

import { receivedBreakdown, unaccountedFindings } from '../receipt-outcomes'

const t = (_k: string, fallback?: string) => fallback ?? ''

describe('receivedBreakdown', () => {
  it('lists every place a received finding went, without empty rows', () => {
    const rows = receivedBreakdown(t, {
      received: 2942,
      new: 423,
      suppressed: 0,
      not_stored: 6,
      seen_again: 700,
      repeated: 1800,
      outcomes: { exposure: 13, split: 0 },
      unaccounted: 0,
    })
    expect(rows).toEqual([
      ['Findings received', 2942],
      ['New or reopened', 423],
      ['Seen again, unchanged', 700],
      ['Repeated in the same scan', 1800],
      ['Not stored', 6],
      ['Filed as exposures', 13],
    ])
  })

  it('shows what older receipts leave unexplained', () => {
    const rows = receivedBreakdown(t, {
      received: 10,
      new: 2,
      suppressed: 0,
      not_stored: 0,
      unaccounted: 8,
    })
    expect(rows).toContainEqual(['Not explained by older receipts', 8])
  })
})

describe('unaccountedFindings', () => {
  const c = { created: 2, stillDetected: 3, reopened: 1, suppressed: 1, failed: 1, skipped: 2 }
  it('is zero on a reconciled receipt; split adds to received; unknown codes are ignored', () => {
    expect(unaccountedFindings(13, c, { merged: 4, exposure: 1, split: 2, unknown: 50 })).toBe(0)
    expect(unaccountedFindings(15, c, { merged: 4, exposure: 1, split: 2 })).toBe(2)
  })

  it('leaves notes on stored findings out of the sum, and shows them', () => {
    expect(unaccountedFindings(10, c, { address_shortened: 3, value_shortened: 2 })).toBe(0)
    const rows = receivedBreakdown(t, {
      received: 3,
      new: 3,
      suppressed: 0,
      not_stored: 0,
      outcomes: { address_shortened: 1 },
    })
    expect(rows).toContainEqual(['Stored with a shortened address', 1])
  })

  it('names the reports a stopped source sent', () => {
    const rows = receivedBreakdown(t, {
      received: 5,
      new: 0,
      suppressed: 0,
      not_stored: 0,
      outcomes: { source_retired: 5 },
      unaccounted: 0,
    })
    expect(rows).toContainEqual(['Refused, the source was stopped', 5])
  })

  it('names what a source reported as fixed without being allowed to close it', () => {
    const rows = receivedBreakdown(t, {
      received: 3,
      new: 0,
      suppressed: 0,
      not_stored: 0,
      outcomes: { source_fixed_not_allowed: 3 },
      unaccounted: 0,
    })
    expect(rows).toContainEqual(['Reported fixed, source may not close findings', 3])
  })
})
