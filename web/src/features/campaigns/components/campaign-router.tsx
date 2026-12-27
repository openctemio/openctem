'use client'

import { Main } from '@/components/layout'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared/components/error-state'
import TestCampaignPage from '@/features/pentest/components/test-campaign-page'
import { CampaignDetail } from '@/features/remediation/components/campaign-detail'
import { useCampaignKind } from '../api/campaigns-api'

/**
 * /campaigns/<id>, the one address of a campaign. The server answers the kind
 * of an id the person may read and one 404 for everything else (unknown id,
 * another organization, a campaign they are not on), so the page cannot say
 * why; it offers the way back to the list.
 */
export function CampaignRouter({ id }: { id: string }) {
  const { t } = useTranslation()
  const { data, error, isLoading } = useCampaignKind(id)

  if (data?.kind === 'test') return <TestCampaignPage />
  if (data?.kind === 'fix') {
    return (
      <Main>
        <CampaignDetail campaignId={id} />
      </Main>
    )
  }
  if (error) {
    return (
      <Main>
        <ErrorState
          title={t('campaigns.page.title', 'campaign')}
          error={error}
          back={{ href: '/campaigns', label: t('campaigns.page.back', 'Back to campaigns') }}
        />
      </Main>
    )
  }
  return (
    <Main>
      <Skeleton className="h-8 w-64" aria-busy={isLoading} />
    </Main>
  )
}
