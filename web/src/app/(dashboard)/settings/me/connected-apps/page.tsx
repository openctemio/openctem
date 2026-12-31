'use client'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import {
  revokeMyConnection,
  scopeMyConnection,
  stopMyDetails,
  setAskFirst,
  useMyConnections,
  useMyReach,
  readAsMeMyConnection,
} from '@/features/mcp-oauth/api/connections'
import { ConnectionsList } from '@/features/mcp-oauth/components/connections-list'
import { Permission, useHasPermission } from '@/lib/permissions'

/**
 * The AI applications (MCP clients) the signed-in person connected in this
 * organization (RFC-062 §12). Each one acts as the person and sees only what
 * they can see; disconnecting ends it at once. The page header (the
 * /settings/me layout) says what the list is, so the list stands alone in the
 * settings column, with no card around it.
 */
export default function ConnectedAppsPage() {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useMyConnections()
  const reach = useMyReach(true)
  // How to connect one lives on the AI assistants page (/settings/mcp).
  const canConnect = useHasPermission(Permission.ApiKeysRead)
  return (
    <ConnectionsList
      connections={data?.data}
      isLoading={isLoading}
      error={error}
      onRetry={() => void mutate()}
      onRevoke={revokeMyConnection}
      onScope={scopeMyConnection}
      onReadAsMe={readAsMeMyConnection}
      readsAll={reach.data?.full_data}
      onStopDetails={stopMyDetails}
      onAskFirst={setAskFirst}
      organizationComments={data?.comments}
      emptyTitle={t('mcp.connections.emptyTitle', 'No connected applications')}
      emptyDescription={t(
        'mcp.myConnections.empty',
        'When you connect an AI assistant to {product}, it appears here.'
      )}
      emptyAction={
        canConnect ? (
          <Button asChild variant="outline" size="sm">
            <Link href="/settings/mcp">
              {t('mcp.myConnections.howToConnect', 'How to connect an AI assistant')}
            </Link>
          </Button>
        ) : undefined
      }
    />
  )
}
