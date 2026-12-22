import type { Session } from '../types/account.types'
import { describeUserAgent } from './user-agent'

/** Several sessions of one browser, system and address. */
export interface SessionGroup {
  key: string
  browser: string
  os: string
  ip?: string
  kind: 'desktop' | 'mobile' | 'other'
  /** Most recent first. */
  sessions: Session[]
  lastActivityAt: string
  /** Same browser, system and address as the device being used. */
  matchesCurrent: boolean
}

export interface GroupedSessions {
  current: Session | null
  groups: SessionGroup[]
}

function keyOf(s: Session): string | null {
  const d = describeUserAgent(s.user_agent)
  const known = d.browser !== 'Unknown browser' && d.os !== 'unknown device'
  return known ? `${d.browser}|${d.os}|${s.ip_address ?? ''}` : null
}

const byRecent = (a: Session, b: Session) => b.last_activity_at.localeCompare(a.last_activity_at)

/**
 * This device first, then the others grouped by browser, system and address.
 * A device that cannot be described (no user agent, or one we do not know) is
 * never merged with another: it stays a group of one.
 */
export function groupSessions(sessions: Session[]): GroupedSessions {
  const current = sessions.find((s) => s.is_current) ?? null
  const groups = new Map<string, SessionGroup>()
  for (const s of sessions.filter((x) => !x.is_current).sort(byRecent)) {
    const d = describeUserAgent(s.user_agent)
    const key = keyOf(s) ?? `unknown|${s.id}`
    const g = groups.get(key)
    if (g) {
      g.sessions.push(s)
    } else {
      groups.set(key, {
        key,
        browser: d.browser,
        os: d.os,
        ip: s.ip_address,
        kind: d.kind,
        sessions: [s],
        lastActivityAt: s.last_activity_at,
        matchesCurrent: !!current && keyOf(current) === keyOf(s) && keyOf(s) !== null,
      })
    }
  }
  return {
    current,
    groups: [...groups.values()].sort((a, b) => b.lastActivityAt.localeCompare(a.lastActivityAt)),
  }
}
