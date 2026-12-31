import type { AccessChange } from '../api/use-ai-access'

type T = (key: string, fallback: string, values?: Record<string, string | number>) => string

/** How many a change is about, by what it names: "3 people", "2 groups", "4 people and groups". */
export function changedWho(t: T, change: AccessChange, count: number): string {
  const kinds =
    'entries' in change ? change.entries.map((e) => e.kind) : [change.matching.kind ?? 'both']
  if (kinds.every((k) => k === 'person'))
    return t('aiAccess.who.people', '{count} people', { count })
  if (kinds.every((k) => k === 'group'))
    return t('aiAccess.who.groups', '{count} groups', { count })
  return t('aiAccess.who.both', '{count} people and groups', { count })
}
