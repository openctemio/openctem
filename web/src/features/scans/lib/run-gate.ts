/**
 * Whether a saved scan may be started now, and if not, why in plain words
 * (the shared ActionGate: features/shared/lib/action-gate.ts). The API
 * refuses a start while the scan waits for approval; offering Run now and
 * failing after the confirm told the person the same thing, late.
 */
import { OPEN_GATE, refuse, type ActionGate } from '@/features/shared/lib/action-gate'
import type { ScanConfig } from '@/lib/api/scan-types'
import { enTranslate, type Translate } from './translate'

export function scanRunGate(
  config: Pick<ScanConfig, 'approval_status'>,
  t: Translate = enTranslate
): ActionGate {
  if (config.approval_status === 'pending') {
    return refuse(t('scans.gate.approvalPending'))
  }
  return OPEN_GATE
}
