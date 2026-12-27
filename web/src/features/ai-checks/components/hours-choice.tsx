'use client'

import { ChoiceGroup } from '@/components/ui/choice-group'
import { useTranslation } from '@/context/i18n-provider'
import { zoneName } from '../lib/zone-name'
import type { CheckHours } from '../types'

export type HoursValue = 'always' | 'night'

/** Outside working hours, in the reader's own time zone. */
export const NIGHT = (): CheckHours => ({
  from: '19:00',
  to: '07:00',
  zone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
})

export function HoursChoice({
  value,
  onChange,
}: {
  value: HoursValue
  onChange: (value: HoursValue) => void
}) {
  const { t } = useTranslation()
  const { from, to, zone } = NIGHT()
  const label = t('aiWork.hours.label', 'When does it work?')
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">{label}</p>
      <ChoiceGroup
        label={label}
        value={value}
        onValueChange={onChange}
        options={[
          { value: 'always', label: t('aiWork.hours.always', 'Day and night') },
          {
            value: 'night',
            label: t('aiWork.hours.night', 'Only at night'),
            hint: t('aiWork.hours.nightHint', '{from} to {to}, {zone}', {
              from,
              to,
              zone: zoneName(zone),
            }),
          },
        ]}
      />
    </div>
  )
}
