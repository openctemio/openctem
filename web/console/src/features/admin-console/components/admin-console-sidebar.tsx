'use client'

import { useEffect, useState } from 'react'
import { usePathname } from 'next/navigation'
import { ArrowLeft, Settings, ShieldCheck } from 'lucide-react'
import {
  Sidebar,
  SidebarContent,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebarActions,
} from '@/components/ui/sidebar'
import { Badge } from '@/components/ui/badge'
import {
  SidebarBrand,
  SIDEBAR_CHIP_CLASS,
  SIDEBAR_CONTEXT_ROW_CLASS,
} from '@/components/layout/sidebar-brand'
import { cn } from '@/lib/utils'
import { GroupedNav, type GroupedNavSection } from '@/components/layout/grouped-nav'
import { NAV_BUTTON_CLASS, NAV_COLUMN_CLASS } from '@/components/layout/nav-group'
import { NavPendingHint, SidebarLink } from '@/components/layout/sidebar-link'
import { SidebarFooterLinks } from '@/components/layout/sidebar-footer-links'
import { ADMIN_API_VERSION_PATH, setAdminApiVersionFetcher } from '@/hooks/use-build-versions'
import { adminFetch } from '@console/lib/admin-api/client'
import { useTranslation } from '@/context/i18n-provider'
import { ConsoleAccountMenu } from './console-account-menu'
import { APPROVALS_PATH } from '../lib/approvals'
import { safeConsolePath } from '../lib/console-navigation'
import {
  activeNavUrl,
  isSettingsRailPath,
  mainNavSections,
  settingsRailSections,
  visibleAdminNav,
} from '../lib/admin-nav-visibility'
import type { AdminNavSection } from '../config/admin-nav'
import { actingRoleLabel, type AdminIdentity } from '../types'

// Help > About reads the API's build through the console's own API proxy.
setAdminApiVersionFetcher(() => adminFetch<unknown>(ADMIN_API_VERSION_PATH))

const RETURN_KEY = 'openctem.admin.settings-return-to'

/**
 * The last console page outside the settings rail, so "Back to console"
 * returns there instead of always to the overview. Per tab, best effort.
 */
function useConsoleReturnPath(onRail: boolean): string {
  const pathname = usePathname()
  const [back, setBack] = useState('/')
  useEffect(() => {
    try {
      if (!onRail) {
        sessionStorage.setItem(RETURN_KEY, pathname + window.location.search)
        return
      }
      // Only a same-origin console path (safeConsolePath), never another site.
      setBack(safeConsolePath(sessionStorage.getItem(RETURN_KEY)))
    } catch {
      // Storage blocked: back goes to the overview.
    }
  }, [onRail, pathname])
  return back
}

interface AdminConsoleSidebarProps {
  admin: AdminIdentity
  onSignOut: () => void
}

/**
 * Console sidebar: the shared brand row, then a fixed "Platform administration"
 * context row (with what the session acts as) where the tenant shell has its
 * organization switcher, then the console navigation, with Help and the
 * signed-in admin's account menu pinned under it.
 * On a settings page the navigation is the settings rail, led by "Back to
 * console", the same model as the tenant app's settings shell.
 */
export function AdminConsoleSidebar({ admin, onSignOut }: AdminConsoleSidebarProps) {
  const pathname = usePathname()
  const { t } = useTranslation()
  // By the administrator's own role, not the session's acting one: a super
  // admin acting read-only still sees every page, and the page offers the
  // elevation next to what it unlocks.
  const visible = visibleAdminNav(admin)
  // What waits for this owner's decision, in view on every page. It comes with
  // the session: the menu sends no request of its own.
  const approvals = admin.approvals_waiting ?? 0
  const onRail = isSettingsRailPath(pathname, visible)
  const backHref = useConsoleReturnPath(onRail)
  const { setOpenMobile } = useSidebarActions()
  const toGrouped = (list: AdminNavSection[]): GroupedNavSection[] =>
    list.map((section, i) => ({
      key: section.title ?? String(i),
      label: section.i18nKey ? t(section.i18nKey, section.title) : section.title,
      items: section.items
        .filter((item) => !item.hideInSidebar)
        .map((item) => ({
          key: item.url,
          title: t(item.i18nKey, item.title),
          url: item.url,
          icon: item.icon,
          ...(item.url === APPROVALS_PATH && approvals > 0
            ? {
                count: approvals,
                countLabel: t(
                  'admin.nav.approvalsWaiting',
                  '{count, plural, one {# request waits for you} other {# requests wait for you}}',
                  { count: approvals }
                ),
              }
            : {}),
        })),
    }))
  const rail = settingsRailSections(visible)
  // The main sidebar ends with one Settings entry that opens the first
  // settings page the administrator may see; on any settings page the
  // sidebar shows the rail instead.
  const settingsUrl = rail[0]?.items[0]?.url
  const sections: GroupedNavSection[] = onRail
    ? toGrouped(rail)
    : [
        ...toGrouped(mainNavSections(visible)),
        ...(settingsUrl
          ? [
              {
                key: 'settings',
                items: [
                  {
                    key: settingsUrl,
                    title: t('admin.nav.group.settings', 'Settings'),
                    url: settingsUrl,
                    icon: Settings,
                  },
                ],
              },
            ]
          : []),
      ]
  const activeUrl = activeNavUrl(pathname, visible)
  const backLabel = t('admin.nav.settings.back', 'Back to console')
  const role = actingRoleLabel(admin)

  return (
    <Sidebar collapsible="icon">
      {/* As the tenant app's header: the brand row (with the Admin chip), then
          the context row where the app has its organization switcher. */}
      <SidebarHeader>
        <SidebarBrand
          href="/"
          badge={
            <Badge variant="secondary" className="shrink-0">
              {t('admin.shell.badge', 'Admin')}
            </Badge>
          }
        />
        <SidebarMenu>
          <SidebarMenuItem>
            {/* The org trigger's 36 px row (44 in the phone drawer): the label
                14/20 (16/24 in the drawer) over the acting role 12/16. */}
            <SidebarMenuButton
              className={cn(SIDEBAR_CONTEXT_ROW_CLASS, 'pointer-events-none py-0')}
              tooltip={t('admin.shell.contextRow', 'Platform administration')}
            >
              <div className={SIDEBAR_CHIP_CLASS}>
                <ShieldCheck className="size-4" />
              </div>
              <div className="grid min-w-0 flex-1 text-start">
                <span className="truncate font-semibold">
                  {t('admin.shell.contextRow', 'Platform administration')}
                </span>
                <span className="truncate text-xs text-muted-foreground">
                  {t(role.key, role.fallback)}
                </span>
              </div>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent>
        <nav
          aria-label={
            onRail
              ? t('admin.nav.group.settings', 'Settings')
              : t('admin.nav.label', 'Console navigation')
          }
          className={NAV_COLUMN_CLASS}
        >
          {onRail && (
            <SidebarMenu>
              <SidebarMenuItem>
                <SidebarMenuButton asChild tooltip={backLabel} className={NAV_BUTTON_CLASS}>
                  <SidebarLink href={backHref} onClick={() => setOpenMobile(false)}>
                    <ArrowLeft className="rtl:rotate-180" />
                    <span>
                      {backLabel}
                      <NavPendingHint />
                    </span>
                  </SidebarLink>
                </SidebarMenuButton>
              </SidebarMenuItem>
            </SidebarMenu>
          )}
          <GroupedNav sections={sections} activeUrl={activeUrl} />
        </nav>
      </SidebarContent>

      {/* The tenant app's footer (Help; an admin has no tenant Settings), then
          the signed-in admin as one row that opens the account menu. */}
      <SidebarFooterLinks shell="admin">
        <SidebarMenuItem>
          <ConsoleAccountMenu admin={admin} onSignOut={onSignOut} />
        </SidebarMenuItem>
      </SidebarFooterLinks>
      <SidebarRail />
    </Sidebar>
  )
}
