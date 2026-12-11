'use client'

/**
 * Whether the scanner a scan names can run now: some online sensor has the
 * tool and may run it. A scan is still created and saved when it cannot (a
 * scan can always be created); only the start is refused (NO_SENSOR_FOR_TOOL),
 * so a start button says so before the press and saves without running
 * instead. Unknown availability (loading, unreadable) never blocks.
 */

import { useMemo } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { OPEN_GATE, refuse, type ActionGate } from '@/features/shared/lib/action-gate'
import { scannerUnavailableReason, useScannerOptions } from '../components/scanner-select'

export function useScannerRunGate(
  toolName: string | undefined,
  zoneId?: string | null
): ActionGate {
  const { t } = useTranslation()
  const { options, availability } = useScannerOptions(false, zoneId)
  return useMemo(() => {
    if (!toolName) return OPEN_GATE
    const tool = options.find((o) => o.name === toolName)
    if (!tool) return OPEN_GATE
    const reason = scannerUnavailableReason(tool, availability, t, !!zoneId)
    return reason ? refuse(reason) : OPEN_GATE
  }, [toolName, options, availability, t, zoneId])
}
