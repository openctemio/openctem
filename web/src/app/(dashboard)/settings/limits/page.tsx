'use client'

import { Main } from '@/components/layout'
import { useTranslation } from '@/context/i18n-provider'
import { OrganizationLimitsUsage } from '@/features/limits/components/organization-limits-usage'
import { PageHeader, PageStack } from '@/features/shared'

/**
 * Settings > Organization > Usage and limits (owners and admins). Listed in the
 * settings rail only while a limit applies to the organization.
 */
export default function UsageAndLimitsPage() {
  const { t } = useTranslation()
  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('settings.item.limits', 'Usage and limits')}
          description={t(
            'settings.desc.limits',
            'The limits that apply to this organization and what it uses.'
          )}
        />
        <OrganizationLimitsUsage />
      </PageStack>
    </Main>
  )
}
