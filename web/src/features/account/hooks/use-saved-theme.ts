'use client'

import { useCallback } from 'react'
import { useTheme } from 'next-themes'

import { isSavedTheme, saveQuickPreference } from '../lib/saved-preferences'

/**
 * The signed-in theme switch: applies the theme here and saves it to the
 * account, so every switch (top bar, user menu, command menu, Preferences)
 * changes the one setting the next browser opens with.
 */
export function useSavedTheme() {
  const { theme, setTheme } = useTheme()
  const choose = useCallback(
    (mode: string) => {
      setTheme(mode)
      if (isSavedTheme(mode)) void saveQuickPreference({ theme: mode })
    },
    [setTheme]
  )
  return { theme, setTheme: choose }
}
