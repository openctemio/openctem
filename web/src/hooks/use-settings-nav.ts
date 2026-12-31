'use client'

import { useMemo } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useTenantModules } from '@/features/integrations/api/use-tenant-modules'
import useSWR from 'swr'
import { LIMITS_APPLY_KEY } from '@/context/bootstrap-session'
import { useNavItemAccess } from '@/lib/permissions/use-filtered-sidebar'
import { subModuleStatus } from '@/lib/permissions/sub-modules'
import {
  settingsHome,
  settingsNav,
  type SettingsNavGroup,
  type SettingsNavItem,
} from '@/config/settings-nav'
import { useBootstrapContextSafe } from '@/context/bootstrap-provider'
import { usePermissions } from '@/lib/permissions/hooks'
import type { SearchableAnchor } from '@/config/settings-search'

export interface VisibleSettingsItem extends SettingsNavItem {
  /** Translated title. */
  label: string
  /** The name in the folding menu: the short one where the page has one. */
  menuLabel: string
  /** Other words search finds the page by: its menu name, its group's old name. */
  searchWords: string[]
  /** Translated description. */
  desc: string
  /** Translated group title. */
  groupLabel: string
  /** English group title (search matches both languages). */
  groupTitle: string
  /** Translated sub-heading of the item's section, if it has one. */
  sectionLabel?: string
  /** The page's settings that search can find, translated. */
  searchAnchors: SearchableAnchor[]
}

export interface VisibleSettingsGroup extends Omit<SettingsNavGroup, 'items'> {
  label: string
  items: VisibleSettingsItem[]
}

/**
 * The settings groups and items the current user may open, translated.
 *
 * An item is hidden when the user lacks its permission, or its module (or
 * integration sub-module) is off for the tenant: the same decision the main
 * sidebar makes (useNavItemAccess, subModuleStatus). A group with no visible
 * item is dropped. "You" items carry no permission, so every signed-in
 * user sees at least that group. An item marked onlyWhenLimitsApply (Usage &
 * limits) is listed only while a limit or a module deny applies to the
 * organization: the session bootstrap says so (limits_apply, owners and
 * admins), so no page load asks for the limits.
 */
export function useSettingsNav(): VisibleSettingsGroup[] {
  const canSee = useNavItemAccess()
  const { subModules } = useTenantModules()
  const { t } = useTranslation()
  // Cache only (null fetcher): the bootstrap seeds it; nothing is fetched.
  const { data: limitsApply = false } = useSWR<boolean>(LIMITS_APPLY_KEY, null, {
    revalidateOnFocus: false,
    revalidateIfStale: false,
  })

  return useMemo(
    () =>
      settingsNav
        .map((group) => {
          const label = t(`settings.group.${group.id}`, group.title)
          const former = group.formerTitle
            ? [t(`settings.groupFormer.${group.id}`, group.formerTitle), group.formerTitle]
            : []
          const items = group.items
            .filter(
              (item) =>
                canSee(item) &&
                (!item.onlyWhenLimitsApply || limitsApply) &&
                subModuleStatus(item.module, item.subModuleKey, subModules) !== false
            )
            .map((item) => {
              const title = t(`settings.item.${item.id}`, item.title)
              const menuLabel = item.menuTitle
                ? t(`settings.menu.${item.id}`, item.menuTitle)
                : title
              return {
                ...item,
                label: title,
                menuLabel,
                searchWords: [menuLabel, item.menuTitle ?? item.title, ...former],
                desc: t(`settings.desc.${item.id}`, item.description),
                groupLabel: label,
                groupTitle: group.title,
                sectionLabel: item.section
                  ? t(`settings.section.${item.section}`, item.section)
                  : undefined,
                searchAnchors: (item.anchors ?? []).map((a) => ({
                  ...a,
                  label: t(`settings.anchor.${item.id}.${a.id}`, a.title),
                })),
              }
            })
          return { ...group, label, items }
        })
        .filter((group) => group.items.length > 0),
    [canSee, subModules, t, limitsApply]
  )
}

/**
 * The page settings opens on for this person (`settingsHome`), or undefined
 * until their permissions and modules have arrived: before that every gated
 * page looks closed, and General would be missed.
 */
export function useSettingsHome(): string | undefined {
  const groups = useSettingsNav()
  const { isBootstrapped, isLoading, error } = useBootstrapContextSafe()
  const { isLoading: permissionsLoading } = usePermissions()
  // They will not arrive: the page that needs no permission still opens.
  if (error && !isBootstrapped) return settingsHome([])
  if (!isBootstrapped || isLoading || permissionsLoading) return undefined
  return settingsHome(groups.flatMap((g) => g.items))
}

export interface SettingsSectionChunk {
  /** Section id; undefined for the group's untitled first section. */
  section?: string
  label?: string
  items: VisibleSettingsItem[]
}

/**
 * Splits a group's visible items into its sections, in order: consecutive
 * items with the same `section` form one chunk. An untitled first chunk is
 * the group's own; when every item of a section is hidden, its heading goes.
 */
export function settingsSections(items: VisibleSettingsItem[]): SettingsSectionChunk[] {
  const chunks: SettingsSectionChunk[] = []
  for (const item of items) {
    const last = chunks.at(-1)
    if (last && last.section === item.section) {
      last.items.push(item)
    } else {
      chunks.push({ section: item.section, label: item.sectionLabel, items: [item] })
    }
  }
  return chunks
}
