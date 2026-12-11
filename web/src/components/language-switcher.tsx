'use client'

import { Languages, Check } from 'lucide-react'
import {
  DropdownMenuSub,
  DropdownMenuSubTrigger,
  DropdownMenuSubContent,
  DropdownMenuPortal,
  DropdownMenuItem,
} from '@/components/ui/dropdown-menu'
import { supportedLocales } from '@/lib/i18n'
import { selectSavedLocale } from '@/features/account/lib/saved-preferences'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

// Native language names — always shown in their own language, never translated.
export const LOCALE_LABELS: Record<string, string> = {
  en: 'English',
  vi: 'Tiếng Việt',
  ar: 'العربية',
}

// Persist the choice in the `locale` cookie (the proxy reads it first, above
// Accept-Language) and reload so the server re-renders with the new x-locale.
export function selectLocale(locale: string) {
  document.cookie = `locale=${locale}; path=/; max-age=31536000; samesite=lax`
  window.location.reload()
}

/** The supported languages as menu items (the active one checked). */
export function LocaleMenuItems({
  onSelect = selectLocale,
}: {
  /** What a pick does; signed-in menus also save it to the account. */
  onSelect?: (locale: string) => void
} = {}) {
  const { locale } = useTranslation()
  return (
    <>
      {supportedLocales.map((l) => (
        <DropdownMenuItem key={l} onClick={() => onSelect(l)} className="gap-2">
          <Check className={cn('h-4 w-4', l === locale ? 'opacity-100' : 'opacity-0')} />
          {LOCALE_LABELS[l] ?? l}
        </DropdownMenuItem>
      ))}
    </>
  )
}

/**
 * A language picker submenu for a DropdownMenu (e.g. the profile menu). Sets the
 * `locale` cookie and reloads. Renders only supported locales; the active one
 * gets a check. Meant to be placed inside a <DropdownMenuContent>.
 */
export function LanguageSwitcher() {
  const { t } = useTranslation()

  return (
    <DropdownMenuSub>
      <DropdownMenuSubTrigger className="gap-2">
        <Languages className="h-4 w-4" />
        {t('common.language', 'Language')}
      </DropdownMenuSubTrigger>
      <DropdownMenuPortal>
        <DropdownMenuSubContent>
          <LocaleMenuItems onSelect={(l) => selectSavedLocale(l, selectLocale)} />
        </DropdownMenuSubContent>
      </DropdownMenuPortal>
    </DropdownMenuSub>
  )
}
