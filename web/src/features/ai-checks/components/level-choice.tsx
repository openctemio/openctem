'use client'

import { ChoiceGroup } from '@/components/ui/choice-group'
import { useTranslation } from '@/context/i18n-provider'
import type { CheckLevel } from '../types'

/** How far the AI may go. It never closes a finding on either level. */
export function LevelChoice({
  value,
  onChange,
}: {
  value: CheckLevel
  onChange: (level: CheckLevel) => void
}) {
  const { t } = useTranslation()
  const label = t('aiWork.level.label', 'How far may the AI go?')
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">{label}</p>
      <ChoiceGroup
        label={label}
        value={value}
        onValueChange={onChange}
        options={[
          {
            value: 'prepare',
            label: t('aiWork.level.prepare', 'Prepare for my decision'),
            hint: t(
              'aiWork.level.prepareHint',
              'Puts findings into groups with reason and evidence. You decide each group.'
            ),
          },
          {
            value: 'advise',
            label: t('aiWork.level.advise', 'Only give advice'),
            hint: t('aiWork.level.adviseHint', 'Writes its answer on each finding, nothing more.'),
          },
        ]}
      />
    </div>
  )
}
