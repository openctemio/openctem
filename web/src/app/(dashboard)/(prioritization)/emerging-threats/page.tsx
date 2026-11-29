'use client'

import { Main } from '@/components/layout'
import { PageHeader, PageStack } from '@/features/shared'
import { ListSettle } from '@/features/shared/components/settle-group'
import { useTranslation } from '@/context/i18n-provider'
import { EmergingThreatsList } from '@/features/emerging-threats'
import { FeedDataAsOf } from '@/features/threat-intel/components/feed-freshness-banner'

export default function EmergingThreatsPage() {
  const { t } = useTranslation()
  const title = t('emergingThreats.title')
  return (
    <Main>
      <PageStack>
        {/* The description ends with the feed's date, which arrives late and
            can wrap it to a second line: the header is in the list section,
            shown once with it (the skeleton keeps the title). */}
        <ListSettle
          header={<PageHeader title={title} description={t('emergingThreats.description')} />}
        >
          <PageHeader
            title={title}
            description={
              <span className="flex flex-wrap items-center gap-x-2">
                <span>{t('emergingThreats.description')}</span>
                <FeedDataAsOf className="text-muted-foreground" />
              </span>
            }
          />
          <EmergingThreatsList />
        </ListSettle>
      </PageStack>
    </Main>
  )
}
