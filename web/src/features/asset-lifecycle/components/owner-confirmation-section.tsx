'use client'

import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  SettingsBlock,
  SettingsFieldGrid,
  SettingsSection,
  SettingsSwitchRow,
} from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import {
  OWNER_CONFIRMATION_DEFAULT_DAYS,
  OWNER_CONFIRMATION_MAX_DAYS,
  OWNER_CONFIRMATION_MIN_DAYS,
  type OwnerConfirmationSettings,
} from '../types'

/** What the section edits: the switch and the interval as typed. */
export interface OwnerConfirmationForm {
  enabled: boolean
  days: string
}

export function ownerConfirmationFormFrom(s: OwnerConfirmationSettings): OwnerConfirmationForm {
  return {
    enabled: !s.disabled,
    days: String(s.interval_days || OWNER_CONFIRMATION_DEFAULT_DAYS),
  }
}

/** The body to save: only what differs from the defaults is sent. */
export function ownerConfirmationPayload(f: OwnerConfirmationForm): OwnerConfirmationSettings {
  const days = Number(f.days)
  return {
    ...(f.enabled ? {} : { disabled: true }),
    ...(days === OWNER_CONFIRMATION_DEFAULT_DAYS ? {} : { interval_days: days }),
  }
}

/** True when the interval is not a whole number of allowed days. */
export function ownerConfirmationError(f: OwnerConfirmationForm): boolean {
  const days = Number(f.days)
  return (
    !Number.isInteger(days) ||
    days < OWNER_CONFIRMATION_MIN_DAYS ||
    days > OWNER_CONFIRMATION_MAX_DAYS
  )
}

interface OwnerConfirmationSectionProps {
  value: OwnerConfirmationForm
  onChange: (next: OwnerConfirmationForm) => void
}

/**
 * The "Owner confirmation" settings section. It is saved by the page's one
 * save bar together with the rest of the page.
 */
export function OwnerConfirmationSection({ value, onChange }: OwnerConfirmationSectionProps) {
  const { t } = useTranslation()
  const invalid = ownerConfirmationError(value)
  return (
    <SettingsSection
      framed
      id="owner-confirmation"
      title={t('settings.assetLifecycle.ownerConfirmation.title', 'Owner confirmation')}
    >
      <SettingsSwitchRow
        id="owner-confirmation-enabled"
        label={t(
          'settings.assetLifecycle.ownerConfirmation.enableLabel',
          'Ask owners to confirm their key assets'
        )}
        hint={t(
          'settings.assetLifecycle.ownerConfirmation.enableHint',
          'Owners of crown jewels and critical public assets are asked now and then if they still own them. It never blocks anything and never removes an owner.'
        )}
        checked={value.enabled}
        onCheckedChange={(enabled) => onChange({ ...value, enabled })}
      />
      <SettingsBlock>
        <SettingsFieldGrid>
          <div className="space-y-2">
            <Label htmlFor="owner-confirmation-days">
              {t('settings.assetLifecycle.ownerConfirmation.days', 'Every N days')}
            </Label>
            <Input
              id="owner-confirmation-days"
              type="number"
              min={OWNER_CONFIRMATION_MIN_DAYS}
              max={OWNER_CONFIRMATION_MAX_DAYS}
              value={value.days}
              disabled={!value.enabled}
              aria-invalid={invalid}
              onChange={(e) => onChange({ ...value, days: e.target.value })}
            />
            <p className={invalid ? 'text-xs text-destructive' : 'text-xs text-muted-foreground'}>
              {t(
                'settings.assetLifecycle.ownerConfirmation.daysHint',
                'Between {min} and {max} days. An owner who confirmed is asked again after this long.',
                { min: OWNER_CONFIRMATION_MIN_DAYS, max: OWNER_CONFIRMATION_MAX_DAYS }
              )}
            </p>
          </div>
        </SettingsFieldGrid>
      </SettingsBlock>
    </SettingsSection>
  )
}
