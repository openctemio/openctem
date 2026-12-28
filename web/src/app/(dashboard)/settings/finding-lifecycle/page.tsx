'use client'

import { Main } from '@/components/layout'
import { ClosingModeSection, RetestSettingsSection } from '@/features/closure-settings'
import { FindingLifecycleSettings } from '@/features/findings/components/lifecycle/finding-lifecycle-settings'
import { PageHeader, PageStack, SettingsSaveScope } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'

/** Settings > Finding lifecycle (server/docs/rfcs/RFC-110-tenant-lifecycles.md). */
export default function FindingLifecycleSettingsPage() {
  const { t } = useTranslation()
  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('settings.item.finding-lifecycle', 'Finding lifecycle')}
          description={t(
            'settings.desc.finding-lifecycle',
            'Your own sub-statuses, moves and the requirements each move needs.'
          )}
        />
        <SettingsSaveScope>
          <ClosingModeSection />
          <RetestSettingsSection />
        </SettingsSaveScope>
        <FindingLifecycleSettings />
      </PageStack>
    </Main>
  )
}
