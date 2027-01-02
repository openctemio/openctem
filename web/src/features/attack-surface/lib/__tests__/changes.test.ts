import { describe, expect, it } from 'vitest'
import {
  changeCountsRequestUrl,
  changesRequestUrl,
  isChangeKind,
  parseTime,
  CHANGE_KINDS,
} from '../changes'

describe('changesRequestUrl', () => {
  const now = new Date('2026-10-11T00:00:00Z')

  it('asks for the last N days with the kinds and a page size', () => {
    const url = new URL(
      changesRequestUrl({ days: 7, kinds: ['host_added', 'dns_dangling'] }, undefined, now),
      'http://x'
    )
    expect(url.pathname).toBe('/api/v1/easm/changes')
    expect(url.searchParams.get('from')).toBe('2026-10-04T00:00:00.000Z')
    expect(url.searchParams.get('to')).toBeNull()
    expect(url.searchParams.get('kind')).toBe('host_added,dns_dangling')
    expect(url.searchParams.get('limit')).toBe('50')
  })

  it('uses an explicit window from a digest link and passes the cursor', () => {
    const url = new URL(
      changesRequestUrl(
        { days: 7, kinds: [], from: '2026-10-05T08:00:00.000Z', to: '2026-10-12T08:00:00.000Z' },
        'abc',
        now
      ),
      'http://x'
    )
    expect(url.searchParams.get('from')).toBe('2026-10-05T08:00:00.000Z')
    expect(url.searchParams.get('to')).toBe('2026-10-12T08:00:00.000Z')
    expect(url.searchParams.get('kind')).toBeNull()
    expect(url.searchParams.get('cursor')).toBe('abc')
  })

  it('starts a relative window at a UTC midnight, so whole days are counted', () => {
    const later = new Date('2026-10-11T13:45:00Z')
    const url = new URL(changesRequestUrl({ days: 7, kinds: [] }, undefined, later), 'http://x')
    expect(url.searchParams.get('from')).toBe('2026-10-04T00:00:00.000Z')
  })

  it('clamps the window so that with today it stays within the 31 days the API allows', () => {
    const later = new Date('2026-10-11T13:45:00Z')
    const url = new URL(changesRequestUrl({ days: 90, kinds: [] }, undefined, later), 'http://x')
    expect(url.searchParams.get('from')).toBe('2026-09-11T00:00:00.000Z')
  })

  it('asks for rows without waiting for the totals, and for the totals on their own', () => {
    const q = { days: 7, kinds: ['host_added' as const], grouped: true }
    const list = new URL(changesRequestUrl(q, undefined, now), 'http://x')
    expect(list.searchParams.get('counts')).toBe('false')
    const counts = new URL(changeCountsRequestUrl(q, now), 'http://x')
    expect(counts.searchParams.get('counts')).toBeNull()
    expect(counts.searchParams.get('from')).toBe('2026-10-04T00:00:00.000Z')
    expect(counts.searchParams.get('limit')).toBe('1')
    // The totals are of the whole window, whatever kinds the list shows.
    expect(counts.searchParams.get('kind')).toBeNull()
    expect(counts.searchParams.get('grouped')).toBeNull()
  })

  it('reads one group on its day', () => {
    const group = { kind: 'exposure_new', detail: 'd', day: '2026-10-09' }
    const url = new URL(
      changesRequestUrl({ days: 7, kinds: [], group }, undefined, now),
      'http://x'
    )
    expect(url.searchParams.get('group_day')).toBe('2026-10-09')
  })
})

describe('kinds and times', () => {
  it('knows the twelve kinds', () => {
    expect(CHANGE_KINDS).toHaveLength(12)
    expect(isChangeKind('host_returned')).toBe(true)
    expect(isChangeKind('cert_expiring')).toBe(true)
    expect(isChangeKind('nope')).toBe(false)
  })
  it('accepts only valid times', () => {
    expect(parseTime('2026-10-05T08:00:00Z')).toBe('2026-10-05T08:00:00.000Z')
    expect(parseTime('yesterday')).toBeUndefined()
    expect(parseTime(null)).toBeUndefined()
  })
})
