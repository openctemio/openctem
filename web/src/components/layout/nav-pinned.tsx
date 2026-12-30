'use client'

import { usePathname } from 'next/navigation'
import { Eye, Pin } from 'lucide-react'
import {
  SidebarGroup,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebarActions,
} from '@/components/ui/sidebar'
import { useTranslation } from '@/context/i18n-provider'
import { useUrlParams } from '@/hooks/use-url-param'
import { resolveLegacyRoute } from '@/config/legacy-routes'
import { safeHref } from '@/lib/safe-href'
import {
  QUICK_VIEW_LABELS,
  quickViewIsDanger,
  quickViewLink,
  quickViewLabelKey,
  type QuickViewKey,
} from '@/features/findings/lib/quick-views'
import { useNavPins, type NavPin } from '@/features/nav-pins/api/use-nav-pins'
import { PinAction } from '@/features/nav-pins/components/pin-action'
import type { NavGroup, NavItem } from '../types'
import { NAV_BUTTON_CLASS, NavClusterLabel } from './nav-group'
import { NavCount } from './nav-count'
import { SidebarLink } from './sidebar-link'
import { formatNumber } from '@/lib/app-locale'

/** Every page the sidebar links to, by path, with its title and icon. */
export function pagesOf(
  groups: NavGroup[]
): Map<string, { title: string; icon?: React.ElementType }> {
  const out = new Map<string, { title: string; icon?: React.ElementType }>()
  const add = (items: NavItem[]) => {
    for (const i of items) {
      if ('url' in i && typeof i.url === 'string') out.set(i.url, { title: i.title, icon: i.icon })
      if ('items' in i && i.items) add(i.items as NavItem[])
    }
  }
  for (const g of groups) add(g.items)
  return out
}

export interface PinnedRow {
  pin: NavPin
  label: string
  href: string
  icon: React.ElementType
  count?: number
  /** The count is a problem to act on (the same rule as in the view picker). */
  danger?: boolean
}

/**
 * The rows the Pinned section shows (pure): a page the sidebar does not offer
 * this person (a permission or module they lack) is left out, as is a link
 * safeHref refuses. A pin of a page that moved shows the page it moved to,
 * once, also when that page is pinned as well.
 */
export function pinnedRows(
  pins: NavPin[],
  pages: Map<string, { title: string; icon?: React.ElementType }>,
  includeInformational: boolean,
  quickViewLabel: (key: string) => string
): PinnedRow[] {
  const rows: PinnedRow[] = []
  for (const p of pins) {
    if (p.kind === 'page') {
      const moved = pages.has(p.ref) ? null : resolveLegacyRoute(p.ref)
      if (moved && pins.some((o) => o.kind === 'page' && o.ref === moved)) continue
      const page = pages.get(moved ?? p.ref)
      const href = safeHref(moved ?? p.ref)
      if (!page || !href) continue
      rows.push({ pin: p, label: page.title, href, icon: page.icon ?? Pin })
    } else if (p.kind === 'quick_view' && p.params) {
      const href = safeHref(quickViewLink({ key: p.ref, params: p.params }, includeInformational))
      if (!href) continue
      rows.push({
        pin: p,
        label: quickViewLabel(p.ref),
        href,
        icon: Eye,
        count: p.count,
        danger: quickViewIsDanger(p.ref),
      })
    } else if (p.kind === 'saved_view' && p.name) {
      const href = safeHref(`/findings?view=${encodeURIComponent(p.ref)}`)
      if (!href) continue
      rows.push({ pin: p, label: p.name, href, icon: Eye, count: p.count })
    }
  }
  return rows
}

/**
 * Pinned: the pages and findings views this person pinned, at the top of the
 * sidebar, each with its live count (computed by the API as this person).
 * Nothing shows until something is pinned.
 */
export function NavPinned({ groups }: { groups: NavGroup[] }) {
  const { t } = useTranslation()
  const pathname = usePathname()
  const search = useUrlParams()
  const { setOpenMobile } = useSidebarActions()
  const { pins, includeInformational } = useNavPins()
  const rows = pinnedRows(pins, pagesOf(groups), includeInformational, (k) =>
    t(quickViewLabelKey(k), QUICK_VIEW_LABELS[k as QuickViewKey] ?? k)
  )
  if (rows.length === 0) return null
  const here = `${pathname}${search.toString() ? `?${search.toString()}` : ''}`
  return (
    <>
      <NavClusterLabel label={t('nav.pins.title', 'Pinned')} />
      <SidebarGroup className="p-0" aria-label={t('nav.pins.title', 'Pinned')}>
        <SidebarMenu>
          {rows.map((r) => {
            const active = r.pin.kind === 'page' ? pathname === r.href : here === r.href
            // A pinned page is also a row of the tree below, which holds its
            // fill; the pin mirrors it unfilled. A view has no row of its own.
            const filled = active && r.pin.kind !== 'page'
            return (
              <SidebarMenuItem key={`${r.pin.kind}:${r.pin.ref}`} data-slot="nav-pinned-item">
                <SidebarMenuButton
                  asChild
                  isActive={filled}
                  data-current={active && !filled ? true : undefined}
                  tooltip={r.label}
                  className={NAV_BUTTON_CLASS}
                >
                  <SidebarLink
                    href={r.href}
                    aria-current={active ? 'page' : undefined}
                    onClick={() => setOpenMobile(false)}
                  >
                    <r.icon aria-hidden />
                    <span dir="auto" className="truncate [unicode-bidi:isolate]">
                      {r.label}
                    </span>
                    {typeof r.count === 'number' && r.count > 0 && (
                      <NavCount tone={r.danger ? 'danger' : 'muted'}>
                        {formatNumber(r.count)}
                      </NavCount>
                    )}
                  </SidebarLink>
                </SidebarMenuButton>
                <PinAction pin={r.pin} label={r.label} />
              </SidebarMenuItem>
            )
          })}
        </SidebarMenu>
      </SidebarGroup>
    </>
  )
}
