import type { AccessChange, AIRole } from '../api/use-ai-access'

type T = (key: string, fallback: string, values?: Record<string, string | number>) => string

export const AI_ROLES: AIRole[] = ['use', 'work']

export function roleLabel(t: T, role: AIRole): string {
  return role === 'work'
    ? t('aiAccess.role.work', 'Takes work by itself')
    : t('aiAccess.role.use', 'Use AI')
}

/** What a role gives; without AI triage only outside AI applications are left. */
export function roleHint(t: T, role: AIRole, triage: boolean): string {
  if (!triage)
    return role === 'work'
      ? t(
          'aiAccess.role.workHintOff',
          'Also: AI starts on what is assigned to this person once AI triage is on.'
        )
      : t('aiAccess.role.useHintOff', 'Connect an outside AI application.')
  return role === 'work'
    ? t('aiAccess.role.workHint', 'Also: AI starts at once on what is assigned to this person.')
    : t('aiAccess.role.useHint', 'Ask, give work, chat.')
}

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

/** What a change did, in one line. */
export function changedText(t: T, change: AccessChange, count: number): string {
  const who = changedWho(t, change, count)
  return change.role === 'none'
    ? t('aiAccess.removed', '{who} removed', { who })
    : t('aiAccess.changed', 'AI role changed for {who}', { who })
}
