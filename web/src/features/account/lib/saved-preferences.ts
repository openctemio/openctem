/**
 * Theme and language are one setting per person, kept on the server
 * (Account > Preferences). Every place that changes them (the Preferences
 * page, the user menu) saves there, and the app applies the saved values on
 * any browser: the sign-in sets the language before the first page, and the
 * app shell applies both from the profile it already loads.
 */
import { put } from '@/lib/api/client'
import { userEndpoints } from '@/lib/api/endpoints'
import { supportedLocales } from '@/lib/i18n'
import { accountMutate, mutate } from '@/lib/swr-mutate'

import type { UserPreferences, UserProfile } from '../types/account.types'

export const THEMES = ['light', 'dark', 'system'] as const
export type SavedTheme = (typeof THEMES)[number]

export function isSavedTheme(v: unknown): v is SavedTheme {
  return typeof v === 'string' && (THEMES as readonly string[]).includes(v)
}

export function isSupportedLocale(v: unknown): v is string {
  return typeof v === 'string' && (supportedLocales as readonly string[]).includes(v)
}

/**
 * Saves one preference from a quick switch (the user menu). Best effort: the
 * switch already took effect in this browser; a failed save only means the
 * next browser shows the earlier choice.
 */
export async function saveQuickPreference(input: {
  theme?: SavedTheme
  language?: string
}): Promise<void> {
  try {
    const saved = await put<UserPreferences>(userEndpoints.updatePreferences(), input)
    rememberSavedPreferences(saved)
  } catch {
    // Not saved: this browser keeps the choice; nothing else to do.
  }
}

/**
 * The signed-in language switch: saves the language to the account, then
 * opens the page in it. Signed-out entry pages use selectLocale alone.
 */
export function selectSavedLocale(locale: string, select: (l: string) => void): void {
  void saveQuickPreference({ language: locale }).finally(() => select(locale))
}

/**
 * Puts the preferences the API just saved into the cached profile and the
 * Preferences page's cache, so a shell that mounts later in this page load
 * applies the new values, not the ones the page loaded with.
 */
export function rememberSavedPreferences(saved: UserPreferences | null | undefined): void {
  if (!saved || typeof saved !== 'object') return
  const next: { theme?: string; language?: string } = {}
  if (typeof saved.theme === 'string') next.theme = saved.theme
  if (typeof saved.language === 'string') next.language = saved.language
  const patch = (p: UserProfile | undefined) =>
    p ? { ...p, preferences: { ...p.preferences, ...next } } : p
  // The pages read the organization cache, the shell the default one.
  void mutate(userEndpoints.me(), patch, { revalidate: false })
  void mutate(userEndpoints.updatePreferences(), saved, { revalidate: false })
  void accountMutate(userEndpoints.me(), patch, { revalidate: false })
  void accountMutate(userEndpoints.updatePreferences(), saved, { revalidate: false })
}
