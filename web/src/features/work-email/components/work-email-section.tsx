'use client'

import { useTranslation } from '@/context/i18n-provider'
import { SettingsSection, SettingsSwitchRow } from '@/features/shared'

import { useWorkEmail } from '../api/use-work-email'

/** The organization's switch, saved at once. */
export function WorkEmailSection() {
  const { t } = useTranslation()
  const { data, saving, save } = useWorkEmail()
  if (!data) return null
  return (
    <SettingsSection framed id="work-email" title={t('workEmail.section')}>
      <SettingsSwitchRow
        id="work-email-enabled"
        label={t('workEmail.title')}
        hint={t('workEmail.hint')}
        checked={data.enabled}
        disabled={saving}
        onCheckedChange={(enabled) => void save({ enabled })}
      />
    </SettingsSection>
  )
}
