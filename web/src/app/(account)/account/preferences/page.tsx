'use client'

import { useEffect, useRef, useState } from 'react'
import * as RadioGroupPrimitive from '@radix-ui/react-radio-group'
import { Bell, Check } from 'lucide-react'
import { useTheme } from 'next-themes'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { LOCALE_LABELS, selectLocale } from '@/components/language-switcher'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { supportedLocales } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { usePreferences, useUpdatePreferences } from '@/features/account'
import type { FindingsInformationalPreference, UpdatePreferencesInput } from '@/features/account'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { ErrorState, SettingsGroup, SettingsRow } from '@/features/shared'

type Theme = 'light' | 'dark' | 'system'

const THEMES: ReadonlyArray<{ value: Theme; fallback: string; swatch: string }> = [
  { value: 'light', fallback: 'Light', swatch: 'bg-white' },
  { value: 'dark', fallback: 'Dark', swatch: 'bg-slate-900' }, // palette-ok: a preview of the dark theme, so it must not follow the current theme
  {
    value: 'system',
    fallback: 'System',
    swatch: 'bg-[linear-gradient(135deg,#fff_50%,#0f172a_50%)]',
  },
]

const INFORMATIONAL_CHOICES: ReadonlyArray<{
  value: FindingsInformationalPreference
  fallback: string
}> = [
  { value: 'default', fallback: "Organization's default" },
  { value: 'exclude', fallback: 'Hide informational findings' },
  { value: 'include', fallback: 'Show informational findings' },
]

/**
 * Account > Preferences (docs/specs/account-area.md, R7): a choice applies at
 * once and says Saved; when the save fails the old value comes back with the
 * reason. Saving a new language opens the page again in it.
 */
export default function PreferencesPage() {
  const { t, locale } = useTranslation()
  const { setTheme } = useTheme()
  const { preferences, isLoading, isError, error, mutate } = usePreferences()
  const { updatePreferences } = useUpdatePreferences()

  const [theme, setThemeValue] = useState<Theme>('system')
  const [language, setLanguage] = useState(locale)
  const [informational, setInformational] = useState<FindingsInformationalPreference>('default')
  const [saved, setSaved] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const savedTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)

  useEffect(() => {
    if (!preferences) return
    setThemeValue((preferences.theme as Theme) || 'system')
    setLanguage(preferences.language || locale)
    setInformational(preferences.findings_informational || 'default')
  }, [preferences, locale])
  useEffect(() => () => clearTimeout(savedTimer.current), [])

  const apply = async (patch: UpdatePreferencesInput, revert: () => void) => {
    setFailure(null)
    try {
      await updatePreferences(patch)
      // Read again rather than trusting the PUT response (an older API
      // returned the whole user object there).
      await mutate()
      setSaved(true)
      clearTimeout(savedTimer.current)
      savedTimer.current = setTimeout(() => setSaved(false), 3000)
    } catch (err) {
      revert()
      setSaved(false)
      setFailure(
        getErrorMessage(err, t('account.preferences.saveFailed', 'Could not save preferences'))
      )
      return false
    }
    return true
  }

  const chooseTheme = (next: Theme) => {
    const old = theme
    setThemeValue(next)
    // The theme shows at once.
    setTheme(next)
    void apply({ theme: next }, () => {
      setThemeValue(old)
      setTheme(old)
    })
  }
  const chooseLanguage = async (next: string) => {
    const old = language
    setLanguage(next)
    const ok = await apply({ language: next }, () => setLanguage(old))
    if (ok && next !== locale) selectLocale(next)
  }
  const chooseInformational = (next: FindingsInformationalPreference) => {
    const old = informational
    setInformational(next)
    void apply({ findings_informational: next }, () => setInformational(old))
  }

  if (isLoading) {
    return (
      <div aria-busy="true" className="flex flex-col gap-3">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
      </div>
    )
  }

  // A failed load never shows the defaults as if they were saved.
  if (isError) {
    return (
      <ErrorState
        title={t('account.area.nav.preferences', 'Preferences')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }

  return (
    <>
      <div className="text-cap empty:hidden" aria-live="polite">
        {saved && (
          <p role="status" className="flex items-center gap-1.5 text-muted-foreground">
            <Check aria-hidden className="size-3.5" />
            {t('account.preferences.savedShort', 'Saved')}
          </p>
        )}
        <FieldError id="preferences-error" error={failure} />
      </div>

      <SettingsGroup id="appearance" title={t('account.preferences.appearance', 'Appearance')}>
        <SettingsRow labelId="theme-label" label={t('account.preferences.theme', 'Theme')} wide>
          <RadioGroupPrimitive.Root
            aria-labelledby="theme-label"
            value={theme}
            onValueChange={(v) => chooseTheme(v as Theme)}
            className="grid w-full grid-cols-3 gap-2"
          >
            {THEMES.map((mode) => (
              <RadioGroupPrimitive.Item
                key={mode.value}
                value={mode.value}
                className={cn(
                  'flex flex-col items-center gap-1.5 rounded-md border border-border p-2 text-sm outline-none',
                  'focus-visible:ring-2 focus-visible:ring-ring',
                  'data-[state=checked]:border-primary data-[state=checked]:ring-1 data-[state=checked]:ring-primary'
                )}
              >
                <span
                  aria-hidden
                  className={cn('block h-8 w-full rounded border border-border', mode.swatch)}
                />
                {t(`account.preferences.theme.${mode.value}`, mode.fallback)}
              </RadioGroupPrimitive.Item>
            ))}
          </RadioGroupPrimitive.Root>
        </SettingsRow>
        <SettingsRow wide labelId="language-label" label={t('common.language', 'Language')}>
          <Select value={language} onValueChange={(v) => void chooseLanguage(v)}>
            <SelectTrigger aria-labelledby="language-label" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {supportedLocales.map((l) => (
                <SelectItem key={l} value={l}>
                  {LOCALE_LABELS[l] ?? l}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </SettingsRow>
      </SettingsGroup>

      <SettingsGroup id="findings" title={t('account.preferences.findings', 'Findings')}>
        <SettingsRow
          wide
          labelId="findings-informational-label"
          label={t('account.preferences.findingsInformational', 'Informational findings')}
        >
          <Select
            value={informational}
            onValueChange={(v) => chooseInformational(v as FindingsInformationalPreference)}
          >
            <SelectTrigger
              id="findings-informational"
              aria-labelledby="findings-informational-label"
              className="w-full"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {INFORMATIONAL_CHOICES.map((c) => (
                <SelectItem key={c.value} value={c.value}>
                  {t(`account.preferences.findingsInformational.${c.value}`, c.fallback)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </SettingsRow>
      </SettingsGroup>

      <SettingsGroup
        id="notifications"
        label={t('account.preferences.notifications', 'Notifications')}
      >
        <SettingsRow
          icon={<Bell />}
          label={t('account.preferences.notifications', 'Notifications')}
          hint={t('account.preferences.notificationsHint', 'Set in each organization.')}
        >
          <Button asChild variant="outline">
            <Link href="/settings/me">{t('account.preferences.notificationsOpen', 'Open')}</Link>
          </Button>
        </SettingsRow>
      </SettingsGroup>
    </>
  )
}
