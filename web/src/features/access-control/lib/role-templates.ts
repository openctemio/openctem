/**
 * Which role templates a form lists, and their words in the reader's language
 * (server/docs/specs/role-templates.md). The API stays the authority: it
 * refuses a template that is no longer offered for a new role or team.
 */
import { useCallback } from 'react'
import { useTranslation } from '@/context/i18n-provider'

export type RoleTemplateGroup = 'first' | 'more' | 'addon' | 'retired'

export interface CatalogTemplate {
  id: string
  name: string
  description: string
  offered?: boolean
  group?: string
}

/** Whether the template may be chosen for something new. */
export function isOffered(tpl: { offered?: boolean; group?: string }): boolean {
  return tpl.offered !== false && tpl.group !== 'retired'
}

/**
 * The templates a form lists: the offered ones, and those already carried. A
 * carried one must stay in the list, because a save names every template the
 * team keeps.
 */
export function listedTemplates<T extends CatalogTemplate>(
  templates: readonly T[],
  carried: readonly string[] = []
): T[] {
  return templates.filter((tpl) => isOffered(tpl) || carried.includes(tpl.id))
}

/**
 * Puts a template into the reader's language by its id. A template the
 * dictionary does not know keeps the words of the API.
 */
export function useTemplateText() {
  const { t } = useTranslation()
  return useCallback(
    <T extends CatalogTemplate>(tpl: T): T => ({
      ...tpl,
      name: t(`roleTemplates.${tpl.id}.name`, tpl.name),
      description: isOffered(tpl)
        ? t(`roleTemplates.${tpl.id}.description`, tpl.description)
        : t(
            'roleTemplates.notOffered',
            'No longer offered. If you remove it, you cannot add it again.'
          ),
    }),
    [t]
  )
}
