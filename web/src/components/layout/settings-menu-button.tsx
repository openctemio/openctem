'use client'

import { usePathname } from 'next/navigation'
import { ListTree } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useSidebar, useSidebarActions } from '@/components/ui/sidebar'
import { settingsNavItems } from '@/config/settings-nav'
import { useTranslation } from '@/context/i18n-provider'
import { ShellNoticeFrame } from './main'

/**
 * "Settings menu" above a settings page, on a phone and beside the tablet's
 * icon rail: there the menu with the groups is out of sight, and this opens it
 * by name in one tap. Nothing on a desktop, where the menu stands beside the
 * page, nor on a sub-page, which has its own way back.
 */
export function SettingsMenuButton() {
  const pathname = usePathname()
  const { t } = useTranslation()
  const { isMobile, isTablet, state } = useSidebar()
  const { setOpenMobile } = useSidebarActions()
  const menuOutOfSight = isMobile || (isTablet && state === 'collapsed')
  if (!menuOutOfSight || !settingsNavItems.some((i) => i.url === pathname)) return null
  return (
    // Part of the shell above the page, as its notices are: the page starts after it.
    <ShellNoticeFrame data-slot="shell-banners" className="-mb-3 pt-3">
      <Button
        variant="ghost"
        aria-haspopup="dialog"
        className="-ms-3 max-md:h-control-touch"
        onClick={() => setOpenMobile(true)}
        data-testid="settings-menu-button"
      >
        <ListTree aria-hidden />
        {t('settings.openMenu', 'Settings menu')}
      </Button>
    </ShellNoticeFrame>
  )
}
