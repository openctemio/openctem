'use client'

/**
 * Attack surface › Review (research/117, research/274): the scope decisions
 * that still need a person, as one decision queue (reasons list, the
 * selected reason's rows beside it). Every waiting name and the Not ours
 * undo list are entries of the same list; `?all=1`, `?tab=rejected` and
 * `?reason=` keep working.
 */

import { Main } from '@/components/layout'
import { PageHeader, PageStack } from '@/features/shared'
import { AttackSurfaceSectionTabs } from '@/features/attack-surface'
import { ReviewWorkspace } from '@/features/attack-surface/components/review-workspace'
import { useTranslation } from '@/context/i18n-provider'

export default function AttackSurfaceSuggestionsPage() {
  const { t } = useTranslation()
  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('attackSurface.title', 'Attack surface')}
          description={t(
            'attackSurface.suggestions.description',
            'Names and addresses that need a person to decide whether they are yours. Nothing joins your scope until someone confirms it.'
          )}
        />
        <AttackSurfaceSectionTabs />
        <ReviewWorkspace />
      </PageStack>
    </Main>
  )
}
