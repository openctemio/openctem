'use client'

/**
 * What a member holds (access) and owns (work) in this organization (RFC-050
 * member lifecycle). Shown in the member drawer and in the offboarding wizard.
 * The backend computes it; this only renders.
 */

import { CalendarClock, KeyRound, Shield, Swords, Users, Workflow } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { Skeleton } from '@/components/ui/skeleton'
import { DetailChipList, DetailSection, DetailStat, DetailStatGrid } from '@/features/shared'
import type { LifecycleRef, MemberAccessReport } from '../types/member.types'
import { ownedScheduleCount } from '../lib/member-lifecycle'
import { roleRefDisplayName } from '@/features/access-control/lib/system-role'
import { useUserTeamAccess } from '@/features/access-control/api/use-team-access'
import { formatDate } from '@/lib/app-locale'

function chips(refs: LifecycleRef[] | undefined, withDetail = true) {
  return (refs ?? []).map((r) => ({
    key: r.id,
    label: r.name,
    muted: r.status === 'inactive' || r.status === 'paused' || r.status === 'suspended',
    meta: withDetail && r.detail ? r.detail : undefined,
    tag: r.status && r.status !== 'active' ? r.status : undefined,
  }))
}

export interface MemberAccessReportViewProps {
  report: MemberAccessReport | undefined
  isLoading?: boolean
  /** Hide the "Holds" part (the wizard shows only what must be reassigned). */
  ownedOnly?: boolean
}

export function MemberAccessReportView({
  report,
  isLoading,
  ownedOnly = false,
}: MemberAccessReportViewProps) {
  const { t } = useTranslation()
  const none = t('common.chipList.none', 'None')
  // Access this person inherits from teams (api RFC-127). Nothing is fetched
  // for the offboarding view, and a caller who may not read it just sees none.
  const { grants: teamGrants } = useUserTeamAccess(ownedOnly ? null : report?.user_id)
  if (isLoading) {
    return (
      <div
        className="space-y-2"
        aria-busy="true"
        aria-label={t('org.accessReport.loading', 'Loading access report')}
      >
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    )
  }
  if (!report) return null

  const schedules = [
    ...chips(report.owned_scans),
    ...chips(report.owned_report_schedules),
    ...chips(report.owned_workflows, false),
  ]

  return (
    <div className="space-y-5" data-testid="member-access-report">
      {!ownedOnly && (
        <>
          <DetailStatGrid aria-label={t('org.accessReport.summary', 'Access summary')}>
            <DetailStat
              label={t('org.accessReport.visibleAssets', 'Visible assets')}
              value={
                report.full_data ? t('org.accessReport.allAssets', 'All') : report.visible_assets
              }
              caption={
                report.status === 'suspended'
                  ? t('org.accessReport.noneWhileDisabled', 'none while disabled')
                  : undefined
              }
            />
            <DetailStat
              label={t('org.accessReport.directGrants', 'Direct grants')}
              value={report.direct_grants}
            />
            <DetailStat
              label={t('org.accessReport.accessGroups', 'Access groups')}
              value={report.groups?.length ?? 0}
            />
            <DetailStat
              label={t('org.accessReport.apiKeys', 'API keys')}
              value={report.api_keys?.length ?? 0}
            />
          </DetailStatGrid>
          <DetailSection
            title={t('org.accessReport.roles', 'Roles')}
            icon={Shield}
            count={report.roles?.length ?? 0}
          >
            <DetailChipList
              empty={none}
              chips={chips(
                report.roles?.map((r) => ({ ...r, name: roleRefDisplayName(t, r) })),
                false
              )}
              label={t('org.accessReport.roles', 'Roles')}
            />
          </DetailSection>
          <DetailSection
            title={t('org.accessReport.accessGroups', 'Access groups')}
            icon={Users}
            count={report.groups?.length ?? 0}
          >
            <DetailChipList
              empty={none}
              chips={chips(report.groups)}
              label={t('org.accessReport.accessGroups', 'Access groups')}
            />
          </DetailSection>
          <DetailSection
            title={t('org.accessReport.fromTeams', 'Access from teams')}
            icon={Users}
            count={teamGrants.length}
          >
            <DetailChipList
              empty={none}
              chips={teamGrants.map((g) => ({
                key: `${g.group_id}-${g.role_id}`,
                label: t('org.accessReport.fromTeam', '{role} from team {team}', {
                  role: g.role_name,
                  team: g.group_name,
                }),
                meta: g.member_until
                  ? t('org.accessReport.until', 'until {date}', {
                      date: formatDate(new Date(g.member_until)),
                    })
                  : undefined,
                tag: g.privileged ? t('org.accessReport.elevated', 'elevated') : undefined,
              }))}
              label={t('org.accessReport.fromTeams', 'Access from teams')}
            />
          </DetailSection>
          <DetailSection
            title={t('org.accessReport.apiKeys', 'API keys')}
            icon={KeyRound}
            count={report.api_keys?.length ?? 0}
          >
            <DetailChipList
              empty={none}
              chips={chips(report.api_keys)}
              label={t('org.accessReport.apiKeys', 'API keys')}
            />
          </DetailSection>
          <DetailSection
            title={t('org.lifecycle.serviceAccountKeys', 'Service account keys')}
            icon={KeyRound}
            count={report.service_account_keys?.length ?? 0}
          >
            <p className="mb-2 text-xs text-muted-foreground">
              {t(
                'org.lifecycle.serviceAccountKeysNote',
                'Keys this member minted for service accounts. They are revoked when the member is removed or loses the administrator role.'
              )}
            </p>
            <DetailChipList
              empty={none}
              chips={chips(report.service_account_keys)}
              label={t('org.lifecycle.serviceAccountKeys', 'Service account keys')}
            />
          </DetailSection>
          <DetailSection
            title={t('org.accessReport.pentestEngagements', 'Pentest engagements')}
            icon={Swords}
            count={report.campaigns?.length ?? 0}
          >
            <DetailChipList
              empty={none}
              chips={chips(report.campaigns)}
              label={t('org.accessReport.pentestEngagements', 'Pentest engagements')}
            />
          </DetailSection>
        </>
      )}
      <DetailSection
        title={t('org.accessReport.ownedSchedules', 'Owned schedules')}
        icon={CalendarClock}
        count={ownedScheduleCount(report)}
      >
        <DetailChipList
          empty={none}
          chips={schedules}
          label={t('org.accessReport.ownedSchedules', 'Owned schedules')}
        />
      </DetailSection>
      <DetailStatGrid aria-label={t('org.accessReport.ownedWork', 'Owned work')}>
        <DetailStat
          label={t('org.accessReport.openAssignedFindings', 'Open assigned findings')}
          value={report.assigned_findings}
        />
        <DetailStat
          label={t('org.accessReport.ownedAssets', 'Owned assets')}
          value={report.owned_assets}
        />
        <DetailStat
          label={t('org.accessReport.ownedTasks', 'Open remediation tasks')}
          value={report.owned_tasks ?? 0}
        />
        <DetailStat
          label={t('org.accessReport.ownedCampaigns', 'Open remediation campaigns')}
          value={report.owned_campaigns ?? 0}
        />
      </DetailStatGrid>
      {!ownedOnly && report.status === 'suspended' && (
        <p className="flex items-center gap-2 text-xs text-muted-foreground">
          <Workflow className="h-3.5 w-3.5" />
          {t(
            'org.accessReport.disabledNote',
            'Disabled: groups, grants and ownership are kept frozen until the member is re-enabled or removed from the organization.'
          )}
        </p>
      )}
    </div>
  )
}
