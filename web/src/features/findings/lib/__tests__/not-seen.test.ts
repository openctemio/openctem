import { describe, expect, it } from 'vitest'
import { ACTIVITY_REASONS } from '../activity-reasons'
import { notSeenSince, retestIsUrgent } from '../not-seen'

const seen = '2026-11-05T09:00:00Z'

describe('notSeenSince', () => {
  it('is the last sighting of an open finding that later checks did not see', () => {
    expect(notSeenSince({ observation: 'stale', status: 'confirmed', lastSeenAt: seen })).toBe(seen)
  })

  it('is absent while the finding is seen, and once it is closed', () => {
    expect(
      notSeenSince({ observation: 'present', status: 'new', lastSeenAt: seen })
    ).toBeUndefined()
    for (const status of ['resolved', 'false_positive', 'accepted', 'duplicate'] as const) {
      expect(notSeenSince({ observation: 'stale', status, lastSeenAt: seen })).toBeUndefined()
    }
  })
})

describe('retestIsUrgent', () => {
  it('asks for a retest of a known exploited or P0 finding only', () => {
    expect(retestIsUrgent({ isInKev: true, priorityClass: 'P2' })).toBe(true)
    expect(retestIsUrgent({ priorityClass: 'P0' })).toBe(true)
    expect(retestIsUrgent({ priorityClass: 'P1' })).toBe(false)
  })
})

describe('the history line of software no longer read', () => {
  it('does not suggest the finding is over', () => {
    expect(ACTIVITY_REASONS.not_observed).toBe(
      'Not seen in recent scans. This does not mean it is fixed'
    )
  })
})
