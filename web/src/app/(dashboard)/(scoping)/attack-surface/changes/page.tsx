'use client'

/**
 * Attack surface › Changes: typed changes of the external attack surface
 * (RFC-080). The weekly digest links here with its window.
 */

import { Main } from '@/components/layout'
import { useTranslation } from '@/context/i18n-provider'
import { PageHeader, PageStack } from '@/features/shared'
import { AttackSurfaceSectionTabs, EASMChanges } from '@/features/attack-surface'

export default function AttackSurfaceChangesPage() {
  const { t } = useTranslation()
  return (
    <Main>
      <PageStack>
        <PageHeader title={t('attackSurface.title', 'Attack surface')} />
        <AttackSurfaceSectionTabs />
        <EASMChanges />
      </PageStack>
    </Main>
  )
}
