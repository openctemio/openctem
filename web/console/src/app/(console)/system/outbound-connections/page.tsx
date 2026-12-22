'use client'

import { useTranslation } from '@/context/i18n-provider'
import { SettingsPage } from '@/features/shared'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { useOutboundConnections } from '@console/features/admin-console/api/use-platform-settings'
import {
  OUTBOUND_PERMISSION,
  OutboundConnectionsPanel,
} from '@console/features/admin-console/components/outbound-connections-panel'
import { adminHas } from '@console/features/admin-console/types'

/**
 * System -> Outbound connections: how the platform reaches outside services
 * (directly or through a proxy). Any administrator sees it; a platform owner
 * changes it and runs a test.
 */
export default function OutboundConnectionsSettingsPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const { data, error, isLoading, mutate } = useOutboundConnections()

  return (
    <SettingsPage
      title={t('admin.outbound.pageTitle', 'Outbound connections')}
      description={t(
        'admin.outbound.pageDescription',
        'How the platform reaches code hosts, AI providers, Jira, webhooks and feeds.'
      )}
      state={error ? 'error' : isLoading || !data ? 'loading' : 'ready'}
      error={error}
      onRetry={() => void mutate()}
    >
      {data && (
        <OutboundConnectionsPanel
          settings={data}
          canEdit={adminHas(me, OUTBOUND_PERMISSION)}
          onSaved={() => void mutate()}
        />
      )}
    </SettingsPage>
  )
}
