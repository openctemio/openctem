import type { AIRole } from '../api/use-ai-access'

type T = (key: string, fallback: string) => string

export const AI_ROLES: AIRole[] = ['use', 'work']

export function roleLabel(t: T, role: AIRole): string {
  return role === 'work'
    ? t('aiAccess.role.work', 'Takes work by itself')
    : t('aiAccess.role.use', 'Use AI')
}

export function roleHint(t: T, role: AIRole): string {
  return role === 'work'
    ? t('aiAccess.role.workHint', 'Also: AI starts at once on what is assigned to this person.')
    : t('aiAccess.role.useHint', 'Ask, give work, chat.')
}
