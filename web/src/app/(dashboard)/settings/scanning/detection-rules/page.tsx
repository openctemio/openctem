'use client'

import { Main } from '@/components/layout'
import { useTranslation } from '@/context/i18n-provider'
import { ContentRulesPanel } from '@/features/content-rules'
import { PageHeader, PageStack } from '@/features/shared'

/** Settings › Scanning › Detection rules: technologies and exposed secrets found in scan results. */
export default function DetectionRulesSettingsPage() {
  const { t } = useTranslation()
  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('settings.item.detectionRules', 'Detection rules')}
          description={t(
            'contentRules.page.description',
            'Rules name technologies from scans and find secrets in watched pages.'
          )}
        />
        <ContentRulesPanel />
      </PageStack>
    </Main>
  )
}
