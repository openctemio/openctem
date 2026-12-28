'use client'

import { useTranslation } from '@/context/i18n-provider'
import { Snippet } from './sensor-install-snippets'

/** Removes the container the one-line install starts. */
export const REMOVE_SENSOR_COMMAND = 'docker rm -f openctem-sensor'

/** What a delete does besides the description; one place for one sensor and for several. */
export function useSensorDeleteConsequences(many = false): string[] {
  const { t } = useTranslation()
  return many
    ? [
        t('confirm.sensor.bulkDeleteKeys', 'Their API keys stop: no jobs, no results'),
        t('confirm.sensor.bulkDeleteFindings', 'Findings they reported stay'),
      ]
    : [
        t('confirm.sensor.deleteKey', 'Its API key stops: no jobs, no results'),
        t('confirm.sensor.deleteFindings', 'Findings it reported stay'),
      ]
}

/** Deleting a sensor here does not reach its host: says so, with the command that stops it. */
export function RemoveSensorProgram({ many = false }: { many?: boolean }) {
  const { t } = useTranslation()
  return (
    <div className="space-y-2">
      <p className="text-sm">
        {many
          ? t(
              'confirm.sensor.bulkRemoveProgramHint',
              'The programs keep running on their hosts until you run this there (one-line install):'
            )
          : t(
              'confirm.sensor.removeProgramHint',
              'The program keeps running on its host until you run this there (one-line install):'
            )}
      </p>
      <Snippet
        text={REMOVE_SENSOR_COMMAND}
        label={t('confirm.sensor.removeProgramLabel', 'Remove command')}
      />
    </div>
  )
}
