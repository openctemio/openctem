'use client'

import { useEffect } from 'react'

import { Main } from '@/components/layout'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsCount, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { useAccessRequests } from '@/features/mcp-oauth/api/access-requests'
import {
  setAskFirst,
  useMyConnections,
  revokeOrgConnection,
  scopeOrgConnection,
  stopOrgDetails,
  useMcpPolicy,
  useMcpStatus,
  useOrgConnections,
} from '@/features/mcp-oauth/api/connections'
import { AccessRequestsCard } from '@/features/mcp-oauth/components/access-requests-card'
import { ApprovedPublishersCard } from '@/features/mcp-oauth/components/approved-publishers-card'
import { ConnectPanel } from '@/features/mcp-oauth/components/connect-panel'
import { ConnectionsList } from '@/features/mcp-oauth/components/connections-list'
import { FindingDetailsCard } from '@/features/mcp-oauth/components/finding-details-card'
import { McpPolicyCard } from '@/features/mcp-oauth/components/mcp-policy-card'
import { McpOffNotice } from '@/features/mcp-oauth/components/mcp-off-notice'
import { McpStatusStrip } from '@/features/mcp-oauth/components/mcp-status-strip'
import { OrgClientsCard } from '@/features/mcp-oauth/components/org-clients-card'
import { UnverifiedAppsCard } from '@/features/mcp-oauth/components/unverified-apps-card'
import { PageHeader, PageStack } from '@/features/shared'
import { useDisplayUser } from '@/hooks/use-display-user'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Permission, useCanMutate, useHasPermission } from '@/lib/permissions'

type TabId = 'connect' | 'applications' | 'connections' | 'policy'

/**
 * Outside AI apps (MCP): how to connect (everyone), which applications the
 * organization approves, the members' requests, every connection and the
 * policy, each by the permission the API asks for (docs/specs/ai-rights.md). The tab is in the URL.
 */
export default function MCPSettingsPage() {
  const { t } = useTranslation()
  const [urlTab, setUrlTab] = useUrlFilter('tab', 'connect')
  const [, setWay] = useUrlFilter('way', '')
  const canWriteKeys = useHasPermission(Permission.ApiKeysWrite)
  const { currentTenant, tenants, loadTenants } = useTenant()
  useEffect(() => {
    loadTenants()
  }, [loadTenants])
  const isOrgAdmin = currentTenant?.role === 'owner' || currentTenant?.role === 'admin'
  // The policy and the clients are read with ai:settings:read, the members'
  // requests by owners and administrators, the connections of everybody with
  // ai:connections:manage (API gate).
  const canReadPolicy = useHasPermission(Permission.AISettingsRead)
  const canSeeConnections = useHasPermission(Permission.AIConnectionsManage)
  const canStopDetails = useCanMutate('DELETE /api/v1/mcp-access/settings/finding-details')
  const canWritePolicy = useCanMutate('PUT /api/v1/mcp-access/settings')
  const canRegister = useCanMutate('POST /api/v1/mcp-access/clients') && canReadPolicy
  const policy = useMcpPolicy(canReadPolicy)
  // For everyone: whether connecting works now, and the address to use.
  const status = useMcpStatus(true)
  const mcpOff = (policy.data ?? status.data)?.enabled === false
  const requests = useAccessRequests(isOrgAdmin)

  const available: TabId[] = [
    'connect',
    ...(canReadPolicy ? (['applications'] as const) : []),
    ...(canSeeConnections ? (['connections'] as const) : []),
    ...(canReadPolicy ? (['policy'] as const) : []),
  ]
  const tab: TabId = available.includes(urlTab as TabId) ? (urlTab as TabId) : 'connect'
  // Read when their tab opens: no other tab shows them.
  const orgConnections = useOrgConnections(tab === 'connections')
  // The organization's choice about changes comes with the person's own list.
  const myConnections = useMyConnections(tab === 'connections')
  const user = useDisplayUser()

  const setTab = setUrlTab
  // After registering an application: its next steps.
  const showSteps = () => {
    setTab('connect')
    setWay('own')
  }

  const pendingCount = requests.data?.data.length ?? 0
  const connect = (
    <ConnectPanel
      orgName={currentTenant?.name ?? ''}
      organizations={tenants}
      currentOrgId={currentTenant?.id}
      canWriteKeys={canWriteKeys}
      canReadClients={canReadPolicy}
      canRegister={canRegister}
      canJoin={isOrgAdmin}
      status={{ ...status.data, ...policy.data }}
      statusLoading={status.isLoading}
      onOpenTab={canReadPolicy ? setTab : undefined}
    />
  )
  const policyLoading = (
    <Card>
      <CardHeader>
        <Skeleton className="h-5 w-1/3" />
      </CardHeader>
      <CardContent className="space-y-3">
        <Skeleton className="h-4 w-full" />
        <Skeleton className="h-4 w-2/3" />
      </CardContent>
    </Card>
  )

  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('mcp.page.title', 'Outside AI apps (MCP)')}
          description={t(
            'mcp.page.description',
            'Connect an AI that never sees more than the person connecting it.'
          )}
        />

        {policy.data && <McpStatusStrip policy={policy.data} />}
        {mcpOff && (
          <McpOffNotice canTurnOn={canWritePolicy} onOpenPolicy={() => setTab('policy')} />
        )}

        {available.length === 1 ? (
          connect
        ) : (
          <Tabs value={tab} onValueChange={setTab}>
            <TabsList>
              <TabsTrigger value="connect">{t('mcp.tabs.connect', 'Connect')}</TabsTrigger>
              {available.includes('applications') && (
                <TabsTrigger value="applications">
                  {t('mcp.tabs.applications', 'Applications')}
                  {pendingCount > 0 && <TabsCount value={pendingCount} />}
                </TabsTrigger>
              )}
              {available.includes('connections') && (
                <TabsTrigger value="connections">
                  {t('mcp.tabs.connections', 'Connections')}
                </TabsTrigger>
              )}
              {available.includes('policy') && (
                <TabsTrigger value="policy">{t('mcp.tabs.policy', 'Policy')}</TabsTrigger>
              )}
            </TabsList>

            <TabsContent value="connect">{connect}</TabsContent>

            {available.includes('applications') && (
              <TabsContent value="applications">
                <PageStack>
                  {isOrgAdmin && <AccessRequestsCard canEdit={canWritePolicy} />}
                  {policy.data ? (
                    <ApprovedPublishersCard policy={policy.data} canEdit={canWritePolicy} />
                  ) : (
                    policyLoading
                  )}
                  <OrgClientsCard canEdit={canRegister} onContinue={showSteps} />
                  {policy.data && (
                    <UnverifiedAppsCard policy={policy.data} canEdit={canWritePolicy} />
                  )}
                </PageStack>
              </TabsContent>
            )}

            {available.includes('connections') && (
              <TabsContent value="connections">
                <Card>
                  <CardHeader>
                    <CardTitle>{t('mcp.connections.orgTitle', 'Connected applications')}</CardTitle>
                    <CardDescription>
                      {t(
                        'mcp.connections.orgDescription',
                        'Every AI application a member connected. Disconnecting one ends its access at once.'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <ConnectionsList
                      connections={orgConnections.data?.data}
                      isLoading={orgConnections.isLoading || myConnections.isLoading}
                      error={orgConnections.error}
                      onRetry={() => void orgConnections.mutate()}
                      showUser
                      ownUserId={user?.id ?? ''}
                      onAskFirst={setAskFirst}
                      organizationChanges={myConnections.data?.changes}
                      onRevoke={revokeOrgConnection}
                      onScope={scopeOrgConnection}
                      onStopDetails={stopOrgDetails}
                      emptyTitle={t('mcp.connections.emptyTitle', 'No connected applications')}
                      emptyDescription={t(
                        'mcp.connections.orgEmpty',
                        'When a member connects an AI application, it appears here.'
                      )}
                    />
                  </CardContent>
                </Card>
              </TabsContent>
            )}

            {available.includes('policy') && (
              <TabsContent value="policy">
                {policy.data ? (
                  <PageStack>
                    <McpPolicyCard policy={policy.data} canEdit={canWritePolicy} />
                    <FindingDetailsCard
                      policy={policy.data}
                      canEdit={canWritePolicy}
                      canStop={canStopDetails}
                    />
                  </PageStack>
                ) : (
                  policyLoading
                )}
              </TabsContent>
            )}
          </Tabs>
        )}
      </PageStack>
    </Main>
  )
}
