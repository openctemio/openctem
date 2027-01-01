'use client'

import { Hourglass } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import type { FindingDetail } from '../../types/finding.types'

/** English words of each hold reason (server vulnerability.HoldReasons). */
const HOLD_REASON_TEXT: Record<string, string> = {
  edge_block_page: 'The matched answer was a block or challenge page, not the application.',
  throttled_response: 'The target refused because it got too many requests, or was unavailable.',
  soft_404: 'A page that does not exist gets the same answer.',
  target_throttled: 'The target slowed or blocked the scan while this was checked.',
  timing_based: 'The check decides on response time, which can mislead.',
  oob_weak: 'The outside signal the check got is weak evidence.',
  refused_response: 'Every stored answer refused the request, so the product never answered.',
}

/**
 * "Held for a check": the match has not been shown to be real. The finding
 * stays listed with its priority and deadline.
 */
export function FindingHeldBand({
  finding,
}: {
  finding: Pick<FindingDetail, 'verificationState' | 'holdReasons'>
}) {
  const { t } = useTranslation()
  if (finding.verificationState !== 'held') return null
  return (
    <DetailCallout
      tone="warning"
      icon={Hourglass}
      title={t('findings.held.title', 'Held for a check')}
    >
      {finding.holdReasons?.map((code) => (
        <p key={code}>{t(`findings.held.reason.${code}`, HOLD_REASON_TEXT[code] ?? code)}</p>
      ))}
      <p className="text-muted-foreground">
        {t(
          'findings.held.body',
          'It stays in the list with its priority and deadline, and nothing closes it automatically. Until it is checked it does not count in risk scores or send alerts or tickets.'
        )}
      </p>
    </DetailCallout>
  )
}
