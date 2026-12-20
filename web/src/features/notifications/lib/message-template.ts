/**
 * Channel message settings shared by the add and edit dialogs: the detail
 * levels, the template variables (the API's closed set: a template naming
 * anything else is refused on save) and the presets. The preview is
 * rendered by the API from sample data, with the same code that builds real
 * messages, so what the dialog shows is what the channel gets.
 */

import type { Translate } from '@/lib/api/error-message'

export const DETAIL_LEVELS = ['minimal', 'standard', 'full'] as const
export type DetailLevel = (typeof DETAIL_LEVELS)[number]
export const DEFAULT_DETAIL_LEVEL: DetailLevel = 'standard'

/** The template variables, in the order the editor lists them. */
export const TEMPLATE_VARIABLES = [
  'title',
  'severity',
  'asset',
  'asset_type',
  'what',
  'why',
  'next_step',
  'organization',
  'count',
  'description',
] as const

/** Presets use only the variables above; '' means the default layout. */
export const TEMPLATE_PRESETS = [
  { id: 'default', template: '' },
  { id: 'short', template: '{asset}: {what}\n{next_step}' },
  { id: 'triage', template: '{what}\n{why}\n{next_step}\n{organization}' },
  { id: 'custom', template: null },
] as const

export type TemplatePresetId = (typeof TEMPLATE_PRESETS)[number]['id']

/** A variable name as the API checks it; anything else is not shown. */
const VARIABLE_NAME = /^[a-z0-9_]{1,40}$/

/**
 * The sentence that says what is wrong with a channel's stored layout, in
 * the reader's language, and whether its messages fall back to the default
 * layout (tone error) or still use it (tone muted). Null when it is fine.
 */
export function templateIssueNote(
  issue: { code: string; variables?: string[]; default_layout?: boolean } | undefined,
  t: Translate
): { text: string; short: string; tone: 'error' | 'muted' } | null {
  if (!issue) return null
  const variables = (issue.variables ?? []).filter((v) => VARIABLE_NAME.test(v)).join(', ')
  switch (issue.code) {
    case 'old_variables':
      return {
        text: t(
          'notificationTypes.message.issue.old',
          'The message layout uses old variables: {variables}. Messages still use it. Update it before you save: use description in place of body; the link, severity marker and time are added for you.',
          { variables }
        ),
        short: t('notificationTypes.message.issue.oldShort', 'Message layout uses old variables'),
        tone: 'muted',
      }
    case 'unknown_variables':
      return {
        text: t(
          'notificationTypes.message.issue.unknown',
          'The message layout is no longer valid: it uses variables that do not exist ({variables}). Messages use the default layout until you fix it.',
          { variables }
        ),
        short: t('notificationTypes.message.issue.invalidShort', 'Message layout is not valid'),
        tone: 'error',
      }
    default:
      return {
        text: t(
          'notificationTypes.message.issue.invalid',
          'The message layout is no longer valid: it is too long, has too many lines or has a misplaced brace. Messages use the default layout until you fix it.'
        ),
        short: t('notificationTypes.message.issue.invalidShort', 'Message layout is not valid'),
        tone: 'error',
      }
  }
}

/** The preset a stored template matches, or custom. */
export function presetOf(template: string | undefined): TemplatePresetId {
  const value = template ?? ''
  const found = TEMPLATE_PRESETS.find((p) => p.template === value)
  return found ? found.id : 'custom'
}

/** A stored level, with anything unknown read as the default. */
export function detailLevelOf(value: string | undefined): DetailLevel {
  return (DETAIL_LEVELS as readonly string[]).includes(value ?? '')
    ? (value as DetailLevel)
    : DEFAULT_DETAIL_LEVEL
}
