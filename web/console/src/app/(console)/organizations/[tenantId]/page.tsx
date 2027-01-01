'use client'

import { use } from 'react'
import { useRouter } from 'next/navigation'
import { Main, useBreadcrumbTitle } from '@/components/layout'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ErrorState, PageHeader, PageStack } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { useUrlFilter } from '@/hooks/use-url-param'
import { useListParams } from '@/hooks/use-list-params'
import { useAdminAuditLogs } from '@console/features/admin-console/api/use-admin-audit'
import {
  AuditKindLens,
  auditKind,
} from '@console/features/admin-console/components/audit-kind-lens'
import { AdminActivityTable } from '@console/features/admin-console/components/admin-activity-table'
import { OrganizationSummary } from '@console/features/admin-console/components/organization-summary'
import {
  OrganizationDangerZone,
  OrganizationStatusBadge,
  OrganizationSuspendedNotice,
  OrganizationSuspensionAction,
} from '@console/features/admin-console/components/organization-suspension'
import { useOrganization } from '@console/features/admin-console/api/use-admin-organizations'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { OrganizationAIBudgetPanel } from '@console/features/admin-console/components/organization-ai-budget-panel'
import { OrganizationAuditChainPanel } from '@console/features/admin-console/components/organization-audit-chain-panel'
import {
  OrganizationDashboardDataMenu,
  OrganizationDashboardDataPanel,
} from '@console/features/admin-console/components/organization-dashboard-data-panel'
import { OrganizationLimitsPanel } from '@console/features/admin-console/components/organization-limits-panel'
import { OrganizationModulesPanel } from '@console/features/admin-console/components/organization-modules-panel'
import { OrganizationScanPolicyPanel } from '@console/features/admin-console/components/organization-scan-policy-panel'
import { OrganizationUsersSection } from '@console/features/admin-console/components/organization-users-section'
import { adminHas, adminMayUnlock } from '@console/features/admin-console/types'
import { SSOGuidedSetup } from '@console/features/sso-setup/components/sso-guided-setup'

/** Every administrator action on this organization (admin audit by resource). */
function OrganizationActivity({ tenantId }: { tenantId: string }) {
  const list = useListParams({ filters: { kind: '' } })
  const kind = auditKind(list.filters.kind)
  const { data, isLoading } = useAdminAuditLogs({ page: list.page, resourceId: tenantId, kind })
  return (
    <AdminActivityTable
      entries={data?.data ?? []}
      isLoading={isLoading}
      toolbarStart={
        <AuditKindLens
          value={kind}
          onChange={(v) => list.setFilter('kind', v === 'all' ? 'all' : '')}
        />
      }
      paging={{
        page: list.page,
        pageCount: data?.total_pages ?? 1,
        rowCount: data?.total ?? 0,
        onPageChange: list.setPage,
      }}
    />
  )
}

const TABS = ['overview', 'users', 'limits', 'sso', 'scope', 'activity', 'audit-chain'] as const

export default function AdminOrganizationPage({
  params,
}: {
  params: Promise<{ tenantId: string }>
}) {
  const { tenantId } = use(params)
  const admin = useAdmin()
  const router = useRouter()
  // SSO decides who can sign in to the organization: super admins only.
  const canManageSSO = adminHas(admin, 'platform.tenants.sso.write')
  // Adding people to an organization: operations admins and up.
  const canManageUsers = adminHas(admin, 'platform.tenants.owner_bootstrap')
  // Limits, the AI budget and module denies: one permission, which the Billing
  // role holds without any other write.
  const canChangeLimits = adminHas(admin, 'platform.tenants.limits.write')
  // Suspending an organization (abuse response): operations admins and up.
  // A read-only session sees the button too and unlocks from its dialog.
  const canSuspend =
    adminHas(admin, 'platform.tenants.lifecycle') ||
    adminMayUnlock(admin, 'platform.tenants.lifecycle')
  // Deleting an organization now is irreversible: super admins only.
  const canPurge = adminHas(admin, 'platform.tenants.purge')
  // Re-signing the organization's audit chain is irreversible: super admins only.
  const canRebaselineAuditChain = adminHas(admin, 'platform.tenants.audit_chain.write')
  const { data: org, error, isLoading, mutate } = useOrganization(tenantId)
  const refresh = () => void mutate()
  const { t } = useTranslation()
  // The tab lives in the URL, so a support link can open "SSO of org X".
  const [rawTab, setTab] = useUrlFilter('tab', 'overview')
  const tab = (TABS as readonly string[]).includes(rawTab) ? rawTab : 'overview'
  // The breadcrumb names the organization (it is the way back to the list,
  // so the page has no back link of its own).
  useBreadcrumbTitle(org?.name)

  return (
    <Main>
      <PageStack>
        {error ? (
          <ErrorState
            title={t('admin.organizationsDetailPage.theOrganization', 'the organization')}
            error={error}
            onRetry={refresh}
          />
        ) : isLoading || !org ? (
          <div className="space-y-3">
            <Skeleton className="h-10 w-1/3" />
            <Skeleton className="h-48 w-full" />
          </div>
        ) : (
          <>
            <PageHeader
              title={org.name}
              // The slug is in the summary just below: no description repeats it.
              description={org.description || undefined}
            >
              <OrganizationStatusBadge org={org} />
              {/* Lifting a suspension restores access: a neutral header action. */}
              {canSuspend && org.status === 'suspended' && (
                <OrganizationSuspensionAction org={org} onDone={refresh} />
              )}
              <OrganizationDashboardDataMenu tenantId={org.id} canRebuild={canManageUsers} />
            </PageHeader>
            <OrganizationSuspendedNotice org={org} />
            <Tabs value={tab} onValueChange={setTab}>
              <TabsList>
                <TabsTrigger value="overview">
                  {t('admin.org.tab.overview', 'Overview')}
                </TabsTrigger>
                <TabsTrigger value="users">{t('admin.org.tab.users', 'Members')}</TabsTrigger>
                <TabsTrigger value="limits">{t('admin.org.tab.limits', 'Limits')}</TabsTrigger>
                <TabsTrigger value="sso">{t('admin.org.tab.sso', 'Single sign-on')}</TabsTrigger>
                <TabsTrigger value="scope">{t('admin.org.tab.scope', 'Scope')}</TabsTrigger>
                <TabsTrigger value="activity">
                  {t('admin.org.tab.activity', 'Activity')}
                </TabsTrigger>
                <TabsTrigger value="audit-chain">
                  {t('admin.org.tab.auditChain', 'Audit chain')}
                </TabsTrigger>
              </TabsList>

              <TabsContent value="overview">
                <PageStack>
                  <OrganizationSummary org={org} onOpenTab={setTab} />
                  <OrganizationDashboardDataPanel tenantId={org.id} canRebuild={canManageUsers} />
                  <OrganizationDangerZone
                    org={org}
                    canSuspend={canSuspend}
                    canPurge={canPurge}
                    onChanged={refresh}
                    onDeleted={() => router.push('/organizations')}
                  />
                </PageStack>
              </TabsContent>

              <TabsContent value="users">
                <OrganizationUsersSection
                  tenantId={org.id}
                  orgName={org.name}
                  canManage={canManageUsers}
                  canRecover={adminHas(admin, 'platform.tenants.owner_recovery')}
                  ownerInvitation={org.owner_invitation}
                  emailDelivery={org.email_delivery}
                  onChanged={refresh}
                />
              </TabsContent>

              <TabsContent value="limits">
                <PageStack>
                  <OrganizationLimitsPanel tenantId={org.id} canManage={canChangeLimits} />
                  <OrganizationAIBudgetPanel tenantId={org.id} canManage={canChangeLimits} />
                  <OrganizationModulesPanel tenantId={org.id} canManage={canChangeLimits} />
                </PageStack>
              </TabsContent>

              <TabsContent value="sso">
                <PageStack>
                  <SSOGuidedSetup org={org} canManage={canManageSSO} onChanged={refresh} />
                </PageStack>
              </TabsContent>

              <TabsContent value="scope">
                <OrganizationScanPolicyPanel tenantId={org.id} canEdit={canManageSSO} />
              </TabsContent>

              <TabsContent value="activity">
                <OrganizationActivity tenantId={org.id} />
              </TabsContent>

              <TabsContent value="audit-chain">
                <OrganizationAuditChainPanel
                  tenantId={org.id}
                  orgName={org.name}
                  canRebaseline={canRebaselineAuditChain}
                />
              </TabsContent>
            </Tabs>
          </>
        )}
      </PageStack>
    </Main>
  )
}
