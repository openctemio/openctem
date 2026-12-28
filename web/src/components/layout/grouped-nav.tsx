'use client'

import { useId, type ElementType, type ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebarActions,
} from '@/components/ui/sidebar'
import { formatCount } from '@/lib/format-metric'
import { cn } from '@/lib/utils'
import { NAV_CHEVRON_CLASS } from './nav-classes'
import { NAV_BUTTON_CLASS, NavBadge, NavClusterLabel } from './nav-group'
import { NavCount } from './nav-count'
import { NavPendingHint, SidebarLink } from './sidebar-link'

export interface GroupedNavLink {
  key: string
  title: string
  url: string
  icon: ElementType
  badge?: ReactNode
  /** One line under the title (a search result says what its page is for). */
  hint?: string
  /** A queue that waits for this person: a number at the end of the row; none at 0. */
  count?: number
  /** What the number counts, for a screen reader ("2 requests waiting for you"). */
  countLabel?: string
}

export interface GroupedNavSection {
  key: string
  /** Section heading; omitted for an untitled top section. */
  label?: string
  /**
   * A sub-heading inside the section above (a long settings group): smaller,
   * no divider, and gone on the icon rail, where the rows simply continue.
   */
  sub?: boolean
  /**
   * The section folds: its heading becomes a button, and its rows (and those of
   * its `sub` sections) show while it is open.
   * Closed rows stay in the document, hidden, so nothing is unreachable.
   */
  fold?: { open: boolean; onToggle: () => void }
  /** A `sub` section of a folded group: hidden with it. */
  hidden?: boolean
  items: GroupedNavLink[]
}

interface GroupedNavProps {
  sections: GroupedNavSection[]
  /** Url of the current page's entry; exactly one row is marked current. */
  activeUrl?: string
}

/**
 * A flat, grouped sidebar rail: section heading, then links, two levels at
 * most. Used by the shells whose nav is a list of destinations rather than the
 * CTEM tree: the settings rail and the platform admin console.
 *
 * Built from the main sidebar's own pieces so the two look and behave alike in
 * both states: rows are `SidebarMenuButton` with the main nav's
 * NAV_BUTTON_CLASS (20px icons, same stroke, colours, active and hover
 * states), and sections are separated by NavClusterLabel, which shows the
 * label when expanded and a hairline on the icon rail. Collapsed, every row
 * keeps its tooltip. On phones (sheet), following a link closes the sheet.
 *
 * Not SidebarGroupLabel: collapsed, it slides up by its own height while
 * fading out, and the invisible label then sat on top of the row above it
 * (the settings rail's "Back to app" could not be clicked).
 */
export function GroupedNav({ sections, activeUrl }: GroupedNavProps) {
  const { setOpenMobile } = useSidebarActions()
  const id = useId()

  return (
    <>
      {sections.map((section, i) =>
        section.items.length === 0 ? null : (
          <div key={section.key} hidden={section.hidden} className="flex flex-col">
            {section.fold && (
              <SidebarMenu>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    type="button"
                    aria-expanded={section.fold.open}
                    aria-controls={`${id}-${i}`}
                    onClick={section.fold.onToggle}
                    className={cn(NAV_BUTTON_CLASS, section.fold.open && 'font-medium')}
                  >
                    <span className="min-w-0 flex-1 truncate">{section.label}</span>
                    <ChevronRight
                      aria-hidden
                      className={cn(
                        NAV_CHEVRON_CLASS,
                        section.fold.open && 'rotate-90 rtl:rotate-90'
                      )}
                    />
                  </SidebarMenuButton>
                </SidebarMenuItem>
              </SidebarMenu>
            )}
            {section.label &&
              !section.fold &&
              (section.sub ? (
                <div className="flex h-6 items-end px-1.5 pb-0.5 group-data-[collapsible=icon]:hidden">
                  <span className="truncate text-xs text-muted-foreground">{section.label}</span>
                </div>
              ) : (
                <NavClusterLabel label={section.label} />
              ))}
            <SidebarMenu id={`${id}-${i}`} hidden={section.fold && !section.fold.open}>
              {section.items.map((item) => (
                <SidebarMenuItem key={item.key}>
                  <SidebarMenuButton
                    asChild
                    isActive={item.url === activeUrl}
                    tooltip={item.title}
                    className={cn(NAV_BUTTON_CLASS, item.hint && 'h-auto! items-start py-2')}
                  >
                    <SidebarLink
                      href={item.url}
                      aria-current={item.url === activeUrl ? 'page' : undefined}
                      onClick={() => setOpenMobile(false)}
                    >
                      <item.icon />
                      {item.hint ? (
                        <span className="whitespace-normal!">
                          {item.title}
                          <span className="block text-cap text-muted-foreground">{item.hint}</span>
                          <NavPendingHint />
                        </span>
                      ) : (
                        <span>
                          {item.title}
                          <NavPendingHint />
                        </span>
                      )}
                      {item.badge && <NavBadge variant="soon">{item.badge}</NavBadge>}
                      {!!item.count && (
                        <NavCount tone="action">
                          <span aria-hidden={item.countLabel ? true : undefined}>
                            {formatCount(item.count)}
                          </span>
                          {item.countLabel && <span className="sr-only">{item.countLabel}</span>}
                        </NavCount>
                      )}
                    </SidebarLink>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </div>
        )
      )}
    </>
  )
}
