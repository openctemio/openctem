'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import { usePathname } from 'next/navigation'
import { ArrowLeft, ListTree, Search } from 'lucide-react'
import {
  SidebarInput,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
  useSidebarActions,
} from '@/components/ui/sidebar'
import { useTranslation } from '@/context/i18n-provider'
import { settingsSections, useSettingsNav } from '@/hooks/use-settings-nav'
import { activeSettingsItem, isSettingsShellPath } from '@/config/settings-nav'
import { searchSettings } from '@/config/settings-search'
import { validateRedirectUrl } from '@/lib/redirect'
import { GroupedNav, type GroupedNavSection } from './grouped-nav'
import { SidebarViewSwitch } from './sidebar-nav-view'

const RETURN_KEY = 'openctem:settings-return-to'

/**
 * Remember the last app page (outside the settings shell), so "Back to app"
 * returns there instead of always to the dashboard. Per tab, best effort:
 * storage can be unavailable, and then the link goes to "/".
 */
export function useRememberAppPath() {
  const pathname = usePathname()
  useEffect(() => {
    if (isSettingsShellPath(pathname)) return
    try {
      sessionStorage.setItem(RETURN_KEY, pathname + window.location.search)
    } catch {
      // Storage blocked (private mode, sandbox): fall back to "/".
    }
  }, [pathname])
}

/** Up to this many pages fit without scrolling: nothing folds. */
const FOLD_ABOVE = 12

function readReturnPath(): string {
  try {
    // Only a page of this site.
    return validateRedirectUrl(sessionStorage.getItem(RETURN_KEY))
  } catch {
    // ignore
  }
  return '/'
}

/**
 * The settings rail: rendered in the left sidebar on every settings route
 * (see isSettingsShellPath), in place of the CTEM navigation.
 *
 * "Back to app" (on a phone it shows the app navigation in the open drawer;
 * on desktop it returns to the last app page, see SidebarViewSwitch), a search
 * box that finds pages and the settings inside them
 * (src/config/settings-search.ts), then the groups from
 * src/config/settings-nav.ts, hidden per permission and module.
 *
 * One group is open at a time: the group of the current page, until the person
 * opens another. Group names carry an icon, pages sit indented under them and
 * lines separate the clusters of groups. A person who sees only a few pages (FOLD_ABOVE) gets the plain
 * list, and so does the icon rail, whose group names do not show.
 */
export function SettingsSidebarNav() {
  const pathname = usePathname()
  const { t } = useTranslation()
  const groups = useSettingsNav()
  const [query, setQuery] = useState('')
  const [backHref, setBackHref] = useState('/')
  // At 768-1023 px the docked sidebar is an icon rail, and about 25 settings
  // icons with no names (a touch screen has no hover) cannot be told apart.
  // The rail keeps Back and one button that opens the labelled
  // list; inside that sheet the full navigation shows.
  const { isMobile, isTablet, state } = useSidebar()
  const { setOpenMobile } = useSidebarActions()
  const tabletRail = isTablet && state === 'collapsed'

  // Read after mount: sessionStorage does not exist during server rendering.
  useEffect(() => {
    setBackHref(readReturnPath())
  }, [])

  const active = useMemo(
    () =>
      activeSettingsItem(
        pathname,
        groups.flatMap((g) => g.items)
      ),
    [pathname, groups]
  )
  const activeUrl = active?.url
  const activeGroup = groups.find((g) => g.items.some((i) => i.id === active?.id))?.id

  // The group the person opened or closed, valid while they stay in the group
  // it was chosen from: moving to a page of another group opens that group.
  const [choice, setChoice] = useState<{ from?: string; open?: string } | null>(null)
  const openGroup = choice && choice.from === activeGroup ? choice.open : activeGroup
  const iconRail = !isMobile && state === 'collapsed'
  const folds = !iconRail && groups.reduce((n, g) => n + g.items.length, 0) > FOLD_ABOVE

  // No query: the groups, a long group split by its sub-headings. A query:
  // the matching pages and the matching settings inside them
  // ("Authentication › IP allowlist"), per group.
  const sections: GroupedNavSection[] = useMemo(
    () =>
      groups.flatMap((group, index): GroupedNavSection[] => {
        if (query.trim()) {
          return [
            {
              key: group.id,
              label: group.label,
              items: searchSettings(group.items, query).map((r) => ({
                key: r.key,
                // A setting row shows the setting; it follows its page's row
                // when the page matches too, and keeps the page's icon.
                title: r.label,
                url: r.href,
                icon: r.icon,
                hint: r.description,
              })),
            },
          ]
        }
        const lists = settingsSections(group.items).map((chunk) => ({
          key: `${group.id}:${chunk.section ?? ''}`,
          label: chunk.label,
          items: chunk.items.map((item) => ({
            key: item.id,
            // Under its group's name a page needs only the short one.
            title: folds ? item.menuLabel : item.label,
            url: item.url,
            icon: item.icon,
            badge: item.badge ? t('settings.badge.soon', 'Soon') : undefined,
          })),
        }))
        // The plain list: each sub-heading is a heading of its own.
        if (!folds) {
          return lists.map((list, i) => ({
            ...list,
            label: i === 0 ? group.label : list.label,
            sub: i > 0,
          }))
        }
        const [first, ...more] = lists
        return [
          {
            key: group.id,
            label: group.label,
            items: first.items,
            more,
            // Between neighbours, so a cluster this person has nothing of
            // leaves no line behind.
            divider: index > 0 && groups[index - 1].cluster !== group.cluster,
            fold: {
              icon: group.icon,
              open: openGroup === group.id,
              onToggle: () =>
                setChoice({
                  from: activeGroup,
                  open: openGroup === group.id ? undefined : group.id,
                }),
            },
          },
        ]
      }),
    [groups, query, t, folds, openGroup, activeGroup]
  )
  const noMatch = query.trim() !== '' && sections.every((s) => s.items.length === 0)
  const backLabel = t('settings.backToApp', 'Back to app')
  const filterLabel = t('settings.filter', 'Search settings')

  // Opening a group below the open one closes that one, and the heading that
  // was pressed moves up: keep it in view.
  const navRef = useRef<HTMLElement>(null)
  useEffect(() => {
    if (!choice?.open) return
    navRef.current
      ?.querySelector('button[aria-expanded="true"]')
      ?.scrollIntoView?.({ block: 'nearest' })
  }, [choice])

  return (
    <nav
      ref={navRef}
      aria-label={t('nav.item.settings', 'Settings')}
      className="flex flex-col gap-1"
    >
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarViewSwitch
            view="app"
            href={backHref}
            label={backLabel}
            icon={<ArrowLeft className="rtl:rotate-180" />}
          />
        </SidebarMenuItem>
      </SidebarMenu>
      {tabletRail && (
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              type="button"
              tooltip={t('settings.sections', 'Settings sections')}
              onClick={() => setOpenMobile(true)}
              data-testid="settings-sections-button"
            >
              <ListTree aria-hidden />
              <span>{t('settings.sections', 'Settings sections')}</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      )}
      {/* The filter needs room to type; on the icon rail it is hidden. */}
      <div className="relative mt-1 group-data-[collapsible=icon]:hidden">
        {/* The icon sits on the nav icons' axis and the text starts where the
            item labels start, so the filter lines up with the rows below. */}
        <Search
          aria-hidden
          className="pointer-events-none absolute start-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
        />
        <SidebarInput
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Escape' && query) {
              e.stopPropagation()
              setQuery('')
            }
          }}
          placeholder={`${filterLabel}…`}
          aria-label={filterLabel}
          className="ps-[34px] text-body in-data-[mobile=true]:h-11 in-data-[mobile=true]:text-body"
        />
      </div>
      {!tabletRail && <GroupedNav sections={sections} activeUrl={activeUrl} />}
      {noMatch && (
        <p
          role="status"
          className="px-1.5 py-2 text-sm text-muted-foreground group-data-[collapsible=icon]:hidden"
        >
          {t('settings.noMatch', 'No settings match your filter.')}
        </p>
      )}
    </nav>
  )
}
