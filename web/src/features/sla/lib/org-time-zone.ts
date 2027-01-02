import { useSyncExternalStore } from 'react'

/**
 * The organization's time zone, for due dates: a deadline reads as the same day
 * and the same number of days for everyone in the organization, whatever the
 * viewer's machine says. Set once by the dashboard shell from the
 * organization's settings; empty until then (the viewer's zone applies).
 */
let current: string | undefined
const listeners = new Set<() => void>()

export function setOrgTimeZone(timeZone: string | undefined): void {
  let next = timeZone || undefined
  if (next) {
    try {
      new Intl.DateTimeFormat(undefined, { timeZone: next })
    } catch {
      next = undefined // a zone this browser does not know
    }
  }
  if (next === current) return
  current = next
  listeners.forEach((l) => l())
}

export function getOrgTimeZone(): string | undefined {
  return current
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

export function useOrgTimeZone(): string | undefined {
  return useSyncExternalStore(subscribe, getOrgTimeZone, () => undefined)
}
