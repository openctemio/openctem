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
            'Technology rules name products and versions from what your scans report about each web service. Sensitive-data rules find keys, tokens and internal names in the pages and scripts you watch (Attack surface, Page changes); from other scan results they see only the address, title, server header and script paths. A found secret is kept masked, never in full. Every scan records the rule versions it used.'
          )}
        />
        <ContentRulesPanel />
      </PageStack>
    </Main>
  )
}
