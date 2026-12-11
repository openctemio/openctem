'use client'

import { useCallback, useEffect } from 'react'
import { Check, Moon, Sun } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useTheme } from 'next-themes'
import { put } from '@/lib/api/client'
import { userEndpoints } from '@/lib/api/endpoints'
import { mutate } from '@/lib/swr-mutate'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { HEADER_ICON_BUTTON, HEADER_MENU } from '@/components/layout/header-controls'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'

const MODES = ['light', 'dark', 'system'] as const

/**
 * Choosing a theme in the menu changes it at once and also writes the
 * account's theme preference, so the menu and Account > Preferences are one
 * setting and cannot disagree. Saving is best effort: where the account
 * cannot be written (no session yet), the choice stays on this device.
 */
export function useChooseTheme() {
  const { setTheme } = useTheme()
  return useCallback(
    (mode: (typeof MODES)[number]) => {
      setTheme(mode)
      put(userEndpoints.updatePreferences(), { theme: mode })
        .then(() => mutate(userEndpoints.updatePreferences()))
        .catch(() => {
          /* device-only */
        })
    },
    [setTheme]
  )
}

/**
 * Light / Dark / System as menu rows with a check on the current one: the
 * theme menu of the top bar. On a phone the account menu builds the same rows
 * as its "Theme" step (the phone bar has no theme button).
 */
export function ThemeMenuItems() {
  const { theme } = useTheme()
  const choose = useChooseTheme()
  const { t } = useTranslation()
  const names: Record<(typeof MODES)[number], string> = {
    light: t('nav.header.themeLight', 'Light'),
    dark: t('nav.header.themeDark', 'Dark'),
    system: t('nav.header.themeSystem', 'System'),
  }
  return MODES.map((mode) => (
    <DropdownMenuItem key={mode} onClick={() => choose(mode)}>
      {names[mode]}
      <Check aria-hidden className={cn('ms-auto', theme !== mode && 'invisible')} />
    </DropdownMenuItem>
  ))
}

/**
 * The top bar's theme menu. Below 768 px the app bar hides it (`className`)
 * but keeps it mounted, so it still sets the browser's theme colour.
 */
export function ThemeSwitch({ className }: { className?: string }) {
  const { resolvedTheme } = useTheme()
  const { t } = useTranslation()

  // The browser bar takes the page background token (theme.css `--background`,
  // drawn by body), read after the theme class has been applied.
  useEffect(() => {
    const frame = requestAnimationFrame(() => {
      const meta = document.querySelector("meta[name='theme-color']")
      if (meta) meta.setAttribute('content', getComputedStyle(document.body).backgroundColor)
    })
    return () => cancelAnimationFrame(frame)
  }, [resolvedTheme])

  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className={cn(HEADER_ICON_BUTTON, className)}
          aria-label={t('nav.header.theme', 'Theme')}
          title={t('nav.header.theme', 'Theme')}
        >
          <Sun aria-hidden className="dark:hidden" />
          <Moon aria-hidden className="hidden dark:block" />
        </Button>
      </DropdownMenuTrigger>

      <DropdownMenuContent className={HEADER_MENU}>
        <ThemeMenuItems />
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
