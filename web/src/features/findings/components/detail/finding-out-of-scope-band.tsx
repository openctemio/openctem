'use client'

import { CircleSlash } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import type { FindingDetail } from '../../types/finding.types'

/** Says why a finding opened by its link is missing from the lists. */
export function FindingOutOfScopeBand({
  finding,
}: {
  finding: Pick<FindingDetail, 'assetOutOfScope'>
}) {
  const { t } = useTranslation()
  if (!finding.assetOutOfScope) return null
  return (
    <DetailCallout
      tone="info"
      icon={CircleSlash}
      title={t('findings.outOfScope.bannerTitle', 'Its asset is out of scope')}
    >
      {t(
        'findings.outOfScope.bannerBody',
        'This finding is kept, but left out of lists and counts until the asset is back in scope.'
      )}
    </DetailCallout>
  )
}
