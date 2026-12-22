import { describe, expect, it } from 'vitest'

import { groupSessions } from '../group-sessions'
import type { Session } from '../../types/account.types'

const CHROME_LINUX =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36'
const SAFARI_IOS =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1'

function s(id: string, over: Partial<Session> = {}): Session {
  return {
    id,
    ip_address: '192.0.2.10',
    user_agent: CHROME_LINUX,
    created_at: '2026-12-22T10:00:00Z',
    last_activity_at: '2026-12-22T10:00:00Z',
    is_current: false,
    ...over,
  }
}

describe('groupSessions', () => {
  it('puts this device apart and first', () => {
    const r = groupSessions([s('a'), s('me', { is_current: true })])
    expect(r.current?.id).toBe('me')
    expect(r.groups.flatMap((g) => g.sessions.map((x) => x.id))).toEqual(['a'])
  })

  it('has no current device and no groups when the list is empty', () => {
    expect(groupSessions([])).toEqual({ current: null, groups: [] })
  })

  it('marks the group that is this very device', () => {
    const r = groupSessions([
      s('me', { is_current: true }),
      s('a'),
      s('b', { ip_address: '198.51.100.7' }),
    ])
    const flags = Object.fromEntries(r.groups.map((g) => [g.ip, g.matchesCurrent]))
    expect(flags).toEqual({ '192.0.2.10': true, '198.51.100.7': false })
  })

  it('has no groups when this device is the only session', () => {
    const r = groupSessions([s('me', { is_current: true })])
    expect(r.groups).toEqual([])
  })

  it('joins seven sessions of one browser, system and address into one group', () => {
    const many = Array.from({ length: 7 }, (_, i) => s(`s${i}`))
    const r = groupSessions([s('me', { is_current: true }), ...many])
    expect(r.groups).toHaveLength(1)
    expect(r.groups[0].sessions).toHaveLength(7)
    expect(r.groups[0]).toMatchObject({ browser: 'Chrome', os: 'Linux', ip: '192.0.2.10' })
  })

  it('keeps another address, browser or system in its own group', () => {
    const r = groupSessions([
      s('a'),
      s('b', { ip_address: '198.51.100.7' }),
      s('c', { user_agent: SAFARI_IOS }),
    ])
    expect(r.groups).toHaveLength(3)
  })

  it('never merges unknown devices', () => {
    const r = groupSessions([
      s('u1', { user_agent: undefined }),
      s('u2', { user_agent: undefined }),
      s('u3', { user_agent: 'something else entirely' }),
    ])
    expect(r.groups).toHaveLength(3)
    expect(r.groups.every((g) => g.sessions.length === 1)).toBe(true)
  })

  it('orders groups by their latest activity, and sessions inside by recency', () => {
    const r = groupSessions([
      s('old', { ip_address: '203.0.113.1', last_activity_at: '2026-12-20T10:00:00Z' }),
      s('x1', { last_activity_at: '2026-12-22T09:00:00Z' }),
      s('x2', { last_activity_at: '2026-12-22T11:00:00Z' }),
    ])
    expect(r.groups.map((g) => g.sessions[0].id)).toEqual(['x2', 'old'])
    expect(r.groups[0].sessions.map((x) => x.id)).toEqual(['x2', 'x1'])
    expect(r.groups[0].lastActivityAt).toBe('2026-12-22T11:00:00Z')
  })
})
