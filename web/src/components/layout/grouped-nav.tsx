'use client'

import { Fragment, useId, type ElementType, type ReactNode } from 'react'
import { ChevronRight, Folder } from 'lucide-react'
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  SidebarSeparator,
  useSidebarActions,
} from '@/components/ui/sidebar'
import { formatCount } from '@/lib/format-metric'
import { cn } from '@/lib/utils'
import { NAV_CHEVRON_CLASS, SUB_BUTTON_CLASS, SUB_LABEL_CLASS } from './nav-classes'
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

/** Rows under a sub-heading of a folding section. */
export interface GroupedNavSubList {
  key: string
  label?: string
  items: GroupedNavLink[]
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
   * The section folds: its heading becomes a button with the section's icon,
   * and its rows show while it is open, indented under the guide line of the
   * main sidebar's sub rows and without icons of their own.
   * Closed rows stay in the document, hidden, so nothing is unreachable.
   */
  fold?: { open: boolean; onToggle: () => void; icon?: ElementType }
  items: GroupedNavLink[]
  /** A folding section's further rows, each list under its sub-heading. */
  more?: GroupedNavSubList[]
  /** A hairline above the section: a new cluster of sections starts here. */
  divider?: boolean
}

interface GroupedNavProps {
  sections: GroupedNavSection[]
  /** Url of the current page's entry; exactly one row is marked current. */
  activeUrl?: string
}

/**
 * A grouped sidebar rail: section heading, then links, two levels at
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

  const linkProps = (item: GroupedNavLink) => ({
    'aria-current': item.url === activeUrl ? ('page' as const) : undefined,
    onClick: () => setOpenMobile(false),
  })

  const extras = (item: GroupedNavLink) => (
    <>
      {item.badge && <NavBadge variant="soon">{item.badge}</NavBadge>}
      {!!item.count && (
        <NavCount tone="action">
          <span aria-hidden={item.countLabel ? true : undefined}>{formatCount(item.count)}</span>
          {item.countLabel && <span className="sr-only">{item.countLabel}</span>}
        </NavCount>
      )}
    </>
  )

  const row = (item: GroupedNavLink) => (
    <SidebarMenuItem key={item.key}>
      <SidebarMenuButton
        asChild
        isActive={item.url === activeUrl}
        tooltip={item.title}
        className={cn(NAV_BUTTON_CLASS, item.hint && 'h-auto! items-start py-2')}
      >
        <SidebarLink href={item.url} {...linkProps(item)}>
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
          {extras(item)}
        </SidebarLink>
      </SidebarMenuButton>
    </SidebarMenuItem>
  )

  // A row inside a folding section: the main sidebar's sub row.
  const subRow = (item: GroupedNavLink) => (
    <SidebarMenuSubItem key={item.key}>
      <SidebarMenuSubButton asChild isActive={item.url === activeUrl} className={SUB_BUTTON_CLASS}>
        <SidebarLink href={item.url} {...linkProps(item)}>
          <span className={SUB_LABEL_CLASS}>
            {item.title}
            <NavPendingHint />
          </span>
          {extras(item)}
        </SidebarLink>
      </SidebarMenuSubButton>
    </SidebarMenuSubItem>
  )

  return (
    <>
      {sections.map((section, i) => {
        if (section.items.length === 0) return null
        const { fold } = section
        const Icon = fold?.icon ?? Folder
        return (
          <div key={section.key} className="flex flex-col">
            {section.divider && (
              <SidebarSeparator className="mx-1.5 mb-1 data-[orientation=horizontal]:w-auto" />
            )}
            {fold ? (
              <>
                <SidebarMenu>
                  <SidebarMenuItem>
                    <SidebarMenuButton
                      id={`${id}-${i}-name`}
                      type="button"
                      aria-expanded={fold.open}
                      aria-controls={`${id}-${i}`}
                      data-current={fold.open}
                      onClick={fold.onToggle}
                      className={NAV_BUTTON_CLASS}
                    >
                      <Icon aria-hidden />
                      <span className="min-w-0 flex-1 truncate">{section.label}</span>
                      <ChevronRight
                        aria-hidden
                        className={cn(NAV_CHEVRON_CLASS, fold.open && 'rotate-90 rtl:rotate-90')}
                      />
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                </SidebarMenu>
                <SidebarMenuSub
                  id={`${id}-${i}`}
                  aria-labelledby={`${id}-${i}-name`}
                  hidden={!fold.open}
                >
                  {section.items.map(subRow)}
                  {section.more?.map((list) => (
                    <Fragment key={list.key}>
                      <li className="flex h-6 items-end ps-3 pe-2 pb-0.5">
                        <span className="truncate text-cap text-muted-foreground">
                          {list.label}
                        </span>
                      </li>
                      {list.items.map(subRow)}
                    </Fragment>
                  ))}
                </SidebarMenuSub>
              </>
            ) : (
              <>
                {section.label &&
                  (section.sub ? (
                    <div className="flex h-6 items-end px-1.5 pb-0.5 group-data-[collapsible=icon]:hidden">
                      <span className="truncate text-cap text-muted-foreground">
                        {section.label}
                      </span>
                    </div>
                  ) : (
                    <NavClusterLabel label={section.label} />
                  ))}
                <SidebarMenu>{section.items.map(row)}</SidebarMenu>
              </>
            )}
          </div>
        )
      })}
    </>
  )
}
