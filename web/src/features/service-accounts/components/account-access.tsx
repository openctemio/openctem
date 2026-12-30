'use client'

import { useMemo, useState, type ReactNode } from 'react'
import { AlertTriangle, Plus } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { GROUPS_PAGE_MAX, useGroups } from '@/features/access-control/api/use-groups'
import { useRoles } from '@/features/access-control/api/use-roles'
import {
  roleDisplayDescription,
  roleDisplayName,
  roleRefDisplayName,
} from '@/features/access-control/lib/system-role'
import { ReadOnlyNotice } from '@/features/shared/components/read-only-notice'
import { useSearchQuery } from '@/hooks/use-search-query'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, useCanMutate, usePermissions } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  useServiceAccountAccess,
  useServiceAccountReach,
  type ServiceAccount,
} from '../api/use-service-accounts'
import { offeredRoles, offeredTeams } from '../lib/account-access'
import { PickOneDialog } from './pick-one-dialog'

interface AccountAccessProps {
  account: ServiceAccount
  /** The last read of the accounts failed: what the account holds is not known. */
  failed: boolean
  onRetry: () => void
}

/**
 * The roles and teams of a service account, and what they let it see. The
 * rights are those of the routes: without one, its part is shown without
 * buttons. The account of an AI agent is only shown.
 */
export function AccountAccess({ account, failed, onRetry }: AccountAccessProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const mayRoles =
    useCanMutate(
      'POST /api/v1/users/{userId}/roles',
      'DELETE /api/v1/users/{userId}/roles/{roleId}'
    ) && !account.ai_agent
  const mayTeams =
    useCanMutate(
      'POST /api/v1/groups/{groupId}/members',
      'DELETE /api/v1/groups/{groupId}/members/{userId}'
    ) && !account.ai_agent
  const seesTeams = can(Permission.GroupsRead)
  const seesRoles = can(Permission.RolesRead)

  const { count } = useServiceAccountReach(account.id)
  const { groups } = useGroups({ limit: GROUPS_PAGE_MAX }, seesTeams)
  const access = useServiceAccountAccess(account.id)

  const [adding, setAdding] = useState<'role' | 'team' | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [lastTeam, setLastTeam] = useState<{ id: string; name: string } | null>(null)

  const roles = account.roles ?? []
  const teams = account.teams ?? []
  const assetsOf = useMemo(() => new Map(groups.map((g) => [g.id, g.asset_count])), [groups])
  const accountName = toDisplayText(account.name, 120)

  const take = async (key: string, run: () => Promise<unknown>, failure: string) => {
    setBusy(key)
    try {
      await run()
      setLastTeam(null)
    } catch (err) {
      toast.error(getErrorMessage(err, failure))
    } finally {
      setBusy(null)
    }
  }
  const takeRole = (id: string) =>
    take(
      id,
      () => access.takeRole(id),
      t('settings.serviceAccounts.access.removeRoleFailed', 'Could not remove the role')
    )
  const leaveTeam = (id: string) =>
    take(
      id,
      () => access.leaveTeam(id),
      t('settings.serviceAccounts.access.removeTeamFailed', 'Could not remove it from the team')
    )

  if (failed) {
    return (
      <Alert variant="destructive">
        <AlertTriangle aria-hidden />
        <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
          {t(
            'settings.serviceAccounts.access.loadFailed',
            'The roles and teams of this account could not be loaded.'
          )}
          <Button variant="outline" onClick={onRetry}>
            {t('common.retry', 'Retry')}
          </Button>
        </AlertDescription>
      </Alert>
    )
  }

  return (
    <section className="space-y-3" aria-labelledby="sa-access">
      {!account.ai_agent && !mayRoles && !mayTeams && (
        <ReadOnlyNotice
          reason={t(
            'settings.serviceAccounts.access.viewOnly',
            'View only. Giving roles and teams needs a right you do not have.'
          )}
        />
      )}
      <h3 id="sa-access" className="text-body font-semibold">
        {t('settings.serviceAccounts.access.title', 'Access')}
      </h3>
      {count !== undefined && (
        <p className="text-body" data-testid="account-reach" aria-live="polite">
          {count === 0 && teams.length === 0
            ? t('settings.serviceAccounts.access.seesNone', 'Sees no assets yet. Add it to a team.')
            : t(
                'settings.serviceAccounts.access.sees',
                'Sees {count, plural, one {# asset} other {# assets}}',
                { count }
              )}
        </p>
      )}
      <AccessList
        title={t('settings.serviceAccounts.access.roles', 'Roles')}
        empty={t('settings.serviceAccounts.access.noRoles', 'No role yet')}
        action={
          mayRoles &&
          seesRoles && (
            <AddButton onClick={() => setAdding('role')}>
              {t('settings.serviceAccounts.access.addRole', 'Add role')}
            </AddButton>
          )
        }
        rows={roles.map((r) => ({ id: r.id, name: toDisplayText(roleRefDisplayName(t, r), 120) }))}
        busy={busy}
        onRemove={mayRoles ? (r) => void takeRole(r.id) : undefined}
      />
      <AccessList
        title={t('settings.serviceAccounts.access.teams', 'Teams')}
        empty={t('settings.serviceAccounts.access.noTeams', 'In no team yet')}
        action={
          mayTeams &&
          seesTeams && (
            <AddButton onClick={() => setAdding('team')}>
              {t('settings.serviceAccounts.access.addTeam', 'Add to team')}
            </AddButton>
          )
        }
        rows={teams.map((g) => ({
          id: g.id,
          name: toDisplayText(g.name, 120),
          facts: assetCount(t, assetsOf.get(g.id)),
        }))}
        busy={busy}
        onRemove={
          mayTeams ? (g) => (teams.length === 1 ? setLastTeam(g) : void leaveTeam(g.id)) : undefined
        }
      />
      {adding === 'role' && (
        <AddRoleDialog
          subject={accountName}
          held={new Set(roles.map((r) => r.id))}
          onAdd={access.giveRole}
          onClose={() => setAdding(null)}
        />
      )}
      {adding === 'team' && (
        <AddTeamDialog
          subject={accountName}
          joined={new Set(teams.map((g) => g.id))}
          onAdd={access.joinTeam}
          onClose={() => setAdding(null)}
        />
      )}
      <ConfirmDialog
        open={!!lastTeam}
        onOpenChange={(o) => !o && setLastTeam(null)}
        title={t('confirm.serviceAccount.lastTeamTitle', 'Remove from the team {name}?', {
          name: lastTeam?.name ?? '',
        })}
        desc={t(
          'confirm.serviceAccount.lastTeamDesc',
          'This account will see no assets: its key still works but reads nothing.'
        )}
        confirmText={t('common.remove', 'Remove')}
        destructive
        isLoading={!!lastTeam && busy === lastTeam.id}
        handleConfirm={() => lastTeam && leaveTeam(lastTeam.id)}
      />
    </section>
  )
}

type TFn = ReturnType<typeof useTranslation>['t']

function assetCount(t: TFn, count: number | undefined): string | undefined {
  if (count === undefined) return undefined
  return t(
    'settings.serviceAccounts.access.assets',
    '{count, plural, one {# asset} other {# assets}}',
    { count }
  )
}

function AddButton({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <Button variant="outline" onClick={onClick}>
      <Plus aria-hidden />
      {children}
    </Button>
  )
}

interface AccessRow {
  id: string
  name: string
  facts?: string
}

function AccessList({
  title,
  empty,
  action,
  rows,
  busy,
  onRemove,
}: {
  title: string
  empty: string
  action: ReactNode
  rows: AccessRow[]
  /** The row a removal is running for. */
  busy: string | null
  onRemove?: (row: AccessRow) => void
}) {
  const { t } = useTranslation()
  return (
    <div className="space-y-2">
      <div className="flex min-h-8 items-center justify-between gap-2">
        <h4 className="text-body font-medium">{title}</h4>
        {action}
      </div>
      {rows.length === 0 ? (
        <p className="rounded-md border p-3 text-body text-muted-foreground">{empty}</p>
      ) : (
        <ul aria-label={title} className="divide-y rounded-md border">
          {rows.map((row) => (
            <li key={row.id} className="flex items-center justify-between gap-3 p-3">
              <div className="min-w-0 [overflow-wrap:anywhere]">
                <p className="text-body font-medium">{row.name}</p>
                {row.facts && <p className="text-cap text-muted-foreground">{row.facts}</p>}
              </div>
              {onRemove && (
                <Button
                  variant="outline"
                  className="shrink-0"
                  disabled={busy !== null}
                  aria-label={t('settings.serviceAccounts.access.removeNamed', 'Remove {name}', {
                    name: row.name,
                  })}
                  onClick={() => onRemove(row)}
                >
                  {t('common.remove', 'Remove')}
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

interface AddDialogProps {
  subject: string
  onAdd: (id: string) => Promise<unknown>
  onClose: () => void
}

function AddRoleDialog({ subject, held, onAdd, onClose }: AddDialogProps & { held: Set<string> }) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const { roles, isLoading, error, mutate } = useRoles()
  const [search, setSearch] = useState('')
  const q = search.trim().toLowerCase()
  const rows = offeredRoles(roles, held, can)
    .map((r) => ({
      key: r.id,
      name: toDisplayText(roleDisplayName(t, r), 120),
      facts: toDisplayText(roleDisplayDescription(t, r) ?? '', 200) || undefined,
    }))
    .filter((r) => !q || `${r.name} ${r.facts ?? ''}`.toLowerCase().includes(q))
  return (
    <PickOneDialog
      title={t('settings.serviceAccounts.access.addRole', 'Add role')}
      subject={subject}
      searchPlaceholder={t('settings.serviceAccounts.access.searchRoles', 'Search roles…')}
      search={search}
      onSearch={setSearch}
      rows={isLoading || (error && roles.length === 0) ? undefined : rows}
      error={error}
      onRetry={() => void mutate()}
      note={t(
        'settings.serviceAccounts.access.rolesNote',
        'Not offered: roles for people only, roles with full access, and roles with a right you do not have.'
      )}
      failed={t('settings.serviceAccounts.access.addRoleFailed', 'Could not add the role')}
      onAdd={onAdd}
      onClose={onClose}
    />
  )
}

function AddTeamDialog({
  subject,
  joined,
  onAdd,
  onClose,
}: AddDialogProps & { joined: Set<string> }) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const { term } = useSearchQuery(search)
  const { groups, total, isLoading, error, mutate } = useGroups({
    limit: GROUPS_PAGE_MAX,
    search: term || undefined,
  })
  const rows = offeredTeams(groups, joined).map((g) => ({
    key: g.id,
    name: toDisplayText(g.name, 120),
    facts: assetCount(t, g.asset_count),
  }))
  return (
    <PickOneDialog
      title={t('settings.serviceAccounts.access.addTeam', 'Add to team')}
      subject={subject}
      searchPlaceholder={t('settings.serviceAccounts.access.searchTeams', 'Search teams…')}
      search={search}
      onSearch={setSearch}
      rows={isLoading || (error && groups.length === 0) ? undefined : rows}
      error={error}
      onRetry={() => void mutate()}
      note={t(
        'settings.serviceAccounts.access.teamsNote',
        'Not offered: teams that see all assets.'
      )}
      more={
        total > groups.length
          ? t('common.pick.more', 'The first {count} of {total}. Search to find others.', {
              count: groups.length,
              total,
            })
          : undefined
      }
      failed={t('settings.serviceAccounts.access.addTeamFailed', 'Could not add it to the team')}
      onAdd={onAdd}
      onClose={onClose}
    />
  )
}
