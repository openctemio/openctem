'use client'

import { ShieldQuestion } from 'lucide-react'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { tierLabel } from '../../lib/approval-policy'
import type { FindingDetail } from '../../types/finding.types'

/**
 * Says why a finding is open although an exception matches it: too few people
 * approved that exception. The exception is named only for a reader who may
 * read exceptions (the API leaves the name out otherwise).
 */
export function FindingExceptionBand({
  finding,
}: {
  finding: Pick<FindingDetail, 'approvalShort'>
}) {
  const { t } = useTranslation()
  const short = finding.approvalShort
  if (!short) return null
  return (
    <DetailCallout
      tone="info"
      icon={ShieldQuestion}
      title={t('findings.exceptionShort.title', 'Its exception needs another approval')}
    >
      {t(
        'findings.exceptionShort.body',
        'An exception matches this finding. It has: {has}. This finding needs: {needs}.',
        { has: tierLabel(t, short.has), needs: tierLabel(t, short.needs) }
      )}{' '}
      {short.ruleName && (
        <Link href="/exceptions" className="underline underline-offset-4">
          {short.ruleName}
        </Link>
      )}
    </DetailCallout>
  )
}
