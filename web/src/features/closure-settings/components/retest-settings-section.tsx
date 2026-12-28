'use client'

/**
 * Settings > Finding lifecycle > Automatic retests (server/docs/rfcs/RFC-039):
 * re-run the check that found each eligible finding about once per interval,
 * so a fixed issue is closed (as the closing mode allows) and a regression is
 * reopened without a person. GET/PUT /organization/settings/retest, owners
 * and administrators only (the API's RequireAdmin); others see nothing.
 */

import { useState } from 'react'
import useSWR from 'swr'
import { toast } from 'sonner'

import { Skeleton } from '@/components/ui/skeleton'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import {
  ErrorState,
  SettingsBlock,
  SettingsField,
  SettingsFieldGrid,
  SettingsSaveBar,
  SettingsSection,
  SettingsSwitchRow,
} from '@/features/shared'
import { get, put } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { usePermissions } from '@/lib/permissions'

export const RETEST_SETTINGS_ENDPOINT = '/api/v1/organization/settings/retest'

/** The API's bounds (tenant.RetestSettings); zero means the default. */
export const RETEST_BOUNDS = {
  interval: { min: 6, max: 168, default: 24 },
  cap: { min: 1, max: 2000, default: 200 },
} as const

export interface RetestSettings {
  auto_enabled: boolean
  interval_hours?: number
  daily_cap?: number
  /** Never saved (absent): on. */
  auto_resolve?: boolean
}

interface RetestForm {
  autoEnabled: boolean
  interval: string
  cap: string
  autoResolve: boolean
}

function formOf(s: RetestSettings): RetestForm {
  return {
    autoEnabled: s.auto_enabled,
    interval: s.interval_hours ? String(s.interval_hours) : '',
    cap: s.daily_cap ? String(s.daily_cap) : '',
    autoResolve: s.auto_resolve ?? true,
  }
}

type Bound = { min: number; max: number }

/** A blank field is the default (0); otherwise a whole number in bounds. */
export function parseBounded(raw: string, b: Bound): number | null {
  const v = raw.trim()
  if (v === '') return 0
  if (!/^\d+$/.test(v)) return null
  const n = Number(v)
  return n >= b.min && n <= b.max ? n : null
}

export function RetestSettingsSection() {
  const { t } = useTranslation()
  const { isAdmin } = usePermissions()
  const canManage = isAdmin()
  const { data, error, isLoading, mutate } = useSWR<RetestSettings>(
    canManage ? RETEST_SETTINGS_ENDPOINT : null,
    (url: string) => get<RetestSettings>(url),
    { revalidateOnFocus: false }
  )
  const [form, setForm] = useState<RetestForm | null>(null)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)

  if (!canManage) return null

  const saved = data ? formOf(data) : null
  const current = form ?? saved
  const dirty = !!current && !!saved && JSON.stringify(current) !== JSON.stringify(saved)
  const interval = current ? parseBounded(current.interval, RETEST_BOUNDS.interval) : 0
  const cap = current ? parseBounded(current.cap, RETEST_BOUNDS.cap) : 0
  const set = (patch: Partial<RetestForm>) => current && setForm({ ...current, ...patch })

  const save = async () => {
    if (!current || interval === null || cap === null) return false
    setSaving(true)
    setSaveError(null)
    try {
      const res = await put<RetestSettings>(RETEST_SETTINGS_ENDPOINT, {
        auto_enabled: current.autoEnabled,
        interval_hours: interval,
        daily_cap: cap,
        auto_resolve: current.autoResolve,
      })
      await mutate(res, { revalidate: false })
      setForm(null)
      toast.success(t('settings.retest.saved'))
      return true
    } catch (err) {
      const msg = getErrorMessage(err, t('settings.retest.saveError'))
      setSaveError(msg)
      toast.error(msg)
      return false
    } finally {
      setSaving(false)
    }
  }

  return (
    <SettingsSection
      framed
      id="auto-retest"
      title={t('settings.retest.title')}
      description={t('settings.retest.description')}
    >
      {error ? (
        <ErrorState
          title={t('settings.retest.errorTitle')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : isLoading || !current ? (
        <Skeleton className="h-40 w-full rounded-xl" />
      ) : (
        <>
          <SettingsSwitchRow
            id="retest-auto"
            label={t('settings.retest.auto')}
            hint={t('settings.retest.autoHint')}
            checked={current.autoEnabled}
            onCheckedChange={(v) => set({ autoEnabled: v })}
            disabled={saving}
          />
          <SettingsBlock>
            <SettingsFieldGrid>
              <SettingsField
                id="retest-interval"
                label={t('settings.retest.interval')}
                error={interval === null ? t('settings.retest.intervalError') : undefined}
              >
                {(control) => (
                  <Input
                    {...control}
                    inputMode="numeric"
                    value={current.interval}
                    placeholder={String(RETEST_BOUNDS.interval.default)}
                    disabled={saving || !current.autoEnabled}
                    onChange={(e) => set({ interval: e.target.value })}
                  />
                )}
              </SettingsField>
              <SettingsField
                id="retest-cap"
                label={t('settings.retest.cap')}
                error={cap === null ? t('settings.retest.capError') : undefined}
              >
                {(control) => (
                  <Input
                    {...control}
                    inputMode="numeric"
                    value={current.cap}
                    placeholder={String(RETEST_BOUNDS.cap.default)}
                    disabled={saving || !current.autoEnabled}
                    onChange={(e) => set({ cap: e.target.value })}
                  />
                )}
              </SettingsField>
            </SettingsFieldGrid>
          </SettingsBlock>
          <SettingsSwitchRow
            id="retest-resolve"
            label={t('settings.retest.resolve')}
            hint={t('settings.retest.resolveHint')}
            checked={current.autoResolve}
            onCheckedChange={(v) => set({ autoResolve: v })}
            disabled={saving}
          />
        </>
      )}
      {data && !error && (
        <SettingsSaveBar
          label={t('settings.retest.title')}
          dirty={dirty}
          saving={saving}
          saveDisabled={interval === null || cap === null}
          onSave={save}
          onDiscard={() => {
            setForm(null)
            setSaveError(null)
          }}
          error={saveError}
        />
      )}
    </SettingsSection>
  )
}
