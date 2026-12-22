/**
 * Where a scan runs and which profile it uses: the fields New scan and the
 * quick Scan dialog share (one component per pattern). The server checks the
 * zone and the profile against the organization on every request.
 */

'use client'

import { useTranslation } from '@/context/i18n-provider'
import { FormField } from '@/features/shared/components/forms'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { cn } from '@/lib/utils'
import { Permission, useHasPermission } from '@/lib/permissions'
import { usePlatformScanning } from '@/lib/api/platform-hooks'
import { gateSummary } from '@/features/scan-profiles/gate-summary'
import { useScanProfiles } from '@/lib/api/scan-profile-hooks'
import type { SensorPreference } from '../../types'
import { SENSOR_PREFERENCE_CONFIG } from '../../types'

const DEFAULT_PROFILE = 'default'

/** Auto, the organization's sensors, or the platform's (when offered). */
export function SensorPreferenceField({
  value,
  onChange,
  idPrefix = 'sensor',
}: {
  value: SensorPreference
  onChange: (value: SensorPreference) => void
  /** Prefix of the radio ids (two forms on one page must differ). */
  idPrefix?: string
}) {
  const { t } = useTranslation()
  const { offered: platformOffered } = usePlatformScanning()
  const preferences: SensorPreference[] =
    platformOffered || value === 'platform' ? ['auto', 'tenant', 'platform'] : ['auto', 'tenant']
  return (
    <FormField group label={t('scans.options.whereRuns')} hint={t('scans.options.zoneNote')}>
      <RadioGroup
        value={value}
        onValueChange={(v: SensorPreference) => onChange(v)}
        className="grid grid-cols-1 gap-2 sm:grid-cols-[repeat(auto-fit,minmax(13rem,1fr))]"
      >
        {preferences.map((p) => (
          <label
            key={p}
            htmlFor={`${idPrefix}-${p}`}
            className={cn(
              'flex cursor-pointer items-start gap-2.5 rounded-lg border border-input p-3 hover:bg-muted/50 has-[[data-state=checked]]:border-foreground has-[[data-state=checked]]:bg-foreground/5'
            )}
          >
            <RadioGroupItem value={p} id={`${idPrefix}-${p}`} className="mt-0.5" />
            <span className="min-w-0 space-y-0.5">
              <span className="block text-body font-medium">
                {t(`scans.sensorPref.${p}.label`, SENSOR_PREFERENCE_CONFIG[p].label)}
              </span>
              <span className="block text-dense text-muted-foreground">
                {t(`scans.sensorPref.${p}.description`, SENSOR_PREFERENCE_CONFIG[p].description)}
              </span>
            </span>
          </label>
        ))}
      </RadioGroup>
    </FormField>
  )
}

/**
 * The scan profile (the pass/fail rule). Renders nothing without
 * scan-profiles:read or when the organization has no profile.
 */
export function ScanProfileField({
  value,
  onChange,
  id = 'scan-profile',
}: {
  value: string | undefined
  onChange: (value: string | undefined) => void
  id?: string
}) {
  const { t } = useTranslation()
  const canReadProfiles = useHasPermission(Permission.ScanProfilesRead)
  const { data: profilesData } = useScanProfiles(canReadProfiles ? { per_page: 100 } : undefined, {
    revalidateOnFocus: false,
    isPaused: () => !canReadProfiles,
  })
  const profiles = profilesData?.items ?? []
  if (!canReadProfiles || profiles.length === 0) return null
  const chosen = profiles.find((p) => p.id === value)
  return (
    <FormField
      id={id}
      label={t('scans.options.profile')}
      required={false}
      hint={
        chosen
          ? `${gateSummary(chosen.quality_gate, t)}${chosen.description ? `, ${chosen.description}` : ''}`
          : t('scans.options.profileHelp')
      }
    >
      {(control) => (
        <Select
          value={value ?? DEFAULT_PROFILE}
          onValueChange={(v) => onChange(v === DEFAULT_PROFILE ? undefined : v)}
        >
          <SelectTrigger {...control} className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={DEFAULT_PROFILE}>{t('scans.options.orgDefault')}</SelectItem>
            {profiles.map((p) => (
              <SelectItem key={p.id} value={p.id}>
                {p.name}
                {p.is_default ? t('scans.options.defaultSuffix') : ''}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
    </FormField>
  )
}
