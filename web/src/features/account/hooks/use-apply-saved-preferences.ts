'use client'

import { useEffect, useRef } from 'react'
import { useTheme } from 'next-themes'

import { selectLocale } from '@/components/language-switcher'
import { useTranslation } from '@/context/i18n-provider'

import { useProfile } from '../api/use-profile'
import { isSavedTheme, isSupportedLocale } from '../lib/saved-preferences'

/** Set while this tab reloads into the saved language, so it never loops. */
const RELOADED_FOR_LANGUAGE = 'app_saved_language_applied'

/**
 * Applies the person's saved theme and language once per page load, from the
 * profile the app shell already has (no extra request). A browser where the
 * person never chose anything follows the account, so Preferences and what
 * the screen shows always agree.
 */
export function useApplySavedPreferences() {
  const { profile } = useProfile()
  const { theme, setTheme } = useTheme()
  const { locale } = useTranslation()
  const applied = useRef(false)
  const savedTheme = profile?.preferences?.theme
  const savedLanguage = profile?.preferences?.language

  useEffect(() => {
    if (applied.current || !profile) return
    applied.current = true
    if (isSavedTheme(savedTheme) && savedTheme !== theme) setTheme(savedTheme)
    if (isSupportedLocale(savedLanguage) && savedLanguage !== locale) {
      if (sessionStorage.getItem(RELOADED_FOR_LANGUAGE) === savedLanguage) return
      sessionStorage.setItem(RELOADED_FOR_LANGUAGE, savedLanguage)
      selectLocale(savedLanguage)
    }
  }, [profile, savedTheme, savedLanguage, theme, setTheme, locale])
}
