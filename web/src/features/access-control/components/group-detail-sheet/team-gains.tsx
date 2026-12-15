'use client'

import { ShieldCheck } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { usePentestLabels } from '@/features/pentest/lib/use-pentest-labels'
import { useGroupRoles } from '../../api/use-group-roles'
import { useGroupCampaignRoles } from '../../api/use-group-campaign-roles'

interface TeamGainsProps {
  groupId: string
  /** Only fetch while the dialog is open. */
  enabled: boolean
  /** The team gives access to the assets it owns, whatever else it grants. */
  carriesFullData?: boolean
}

/**
 * What a person gains by joining this team, said before they are added: the
 * roles bound to the team and the roles the team holds on pentest campaigns
 * (a team that is a tester group on a campaign makes every new member a
 * tester there). The team's assets are always in the list.
 */
export function TeamGains({ groupId, enabled, carriesFullData = false }: TeamGainsProps) {
  const { t } = useTranslation()
  const { roleLabel } = usePentestLabels()
  const { roles } = useGroupRoles(groupId, { skip: !enabled })
  const { campaignRoles } = useGroupCampaignRoles(groupId, enabled)
  const named = roles.filter((r) => !r.managed)

  return (
    <div
      className="space-y-1.5 rounded-md border bg-muted/30 p-3 text-sm"
      data-testid="add-member-gains"
    >
      <p className="flex items-center gap-1.5 font-medium">
        <ShieldCheck className="h-4 w-4 text-muted-foreground" aria-hidden />
        {t('org.teamAddMember.gains.title', 'What this person gets')}
      </p>
      <ul className="list-disc space-y-1 ps-5 text-muted-foreground">
        <li>
          {carriesFullData
            ? t(
                'org.teamAddMember.gains.dataFull',
                'Access to all the data of the organization (this team has a full-data role)'
              )
            : t(
                'org.teamAddMember.gains.data',
                'Access to the assets this team owns, and their findings'
              )}
        </li>
        {named.length > 0 && (
          <li>
            {t('org.teamAddMember.gains.roles', 'The roles of this team: {names}', {
              names: named.map((r) => r.name).join(', '),
            })}
          </li>
        )}
        {campaignRoles.map((c) => (
          <li key={c.role} data-testid="add-member-gains-campaign">
            {t(
              'org.teamAddMember.gains.campaigns',
              '{count, plural, one {# pentest campaign} other {# pentest campaigns}} as {role}',
              { count: c.campaigns, role: roleLabel(c.role) }
            )}
          </li>
        ))}
      </ul>
    </div>
  )
}
