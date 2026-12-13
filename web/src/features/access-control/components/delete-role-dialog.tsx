'use client'

import { useEffect } from 'react'
import { Loader2, Trash2, Users } from 'lucide-react'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { confirmName } from '@/lib/confirm-name'
import { useRoleMembers } from '../api/use-roles'
import type { Role } from '../types/role.types'

export interface DeleteRoleDialogProps {
  /** The role asked about; null closes the dialog. */
  role: Role | null
  /** The role's name as the page shows it ("Untitled role" for an empty one). */
  name: string
  isDeleting: boolean
  onOpenChange: (open: boolean) => void
  onDelete: () => unknown
  /** Opens the role's member list, where each member is removed. */
  onShowMembers: (role: Role) => void
}

/**
 * Delete a role. A role that members still hold is never deleted (the API
 * refuses it, so nobody loses access by a delete): the dialog then says to
 * remove its members first, leads to them and offers no delete. The count is
 * read when the dialog opens, not taken from the list, so it is right after
 * the members were removed a moment ago.
 */
export function DeleteRoleDialog({
  role,
  name,
  isDeleting,
  onOpenChange,
  onDelete,
  onShowMembers,
}: DeleteRoleDialogProps) {
  const { t } = useTranslation()
  const { members, isLoading, isError, mutate } = useRoleMembers(role?.id ?? null)
  const roleId = role?.id
  useEffect(() => {
    if (roleId) void mutate()
  }, [roleId, mutate])

  // The list read just now; the list page's own count only when that read failed.
  // When neither is known the delete is still offered: the API decides.
  const count = isError ? role?.members_count : isLoading ? undefined : members.length
  const checking = !isError && count === undefined
  const title = t('confirm.role.deleteTitle', 'Delete the role "{name}"?', { name })

  // People holding the role through a team: the API refuses the delete for
  // them too, so the dialog never says "Nobody has this role" while they do.
  const teamOnly = role?.team_members_count ?? 0
  if (role && count === 0 && teamOnly > 0) {
    return (
      <ConfirmDialog
        open
        onOpenChange={onOpenChange}
        title={title}
        desc={t(
          'confirm.role.deleteTeamHoldersFirst',
          '{members, plural, one {# person has this role through a team. Take the role off that team first: a role that someone still holds cannot be deleted.} other {# people have this role through teams. Take the role off those teams first: a role that someone still holds cannot be deleted.}}',
          { members: teamOnly }
        )}
        confirmText={
          <>
            <Users aria-hidden />
            {t('confirm.role.showWhoHasIt', 'Show who has it')}
          </>
        }
        handleConfirm={() => onShowMembers(role)}
      />
    )
  }

  if (role && count !== undefined && count > 0) {
    return (
      <ConfirmDialog
        open
        onOpenChange={onOpenChange}
        title={title}
        desc={t(
          'confirm.role.deleteMembersFirst',
          '{members, plural, one {# member has this role. Remove that member from it first: a role that someone still holds cannot be deleted.} other {# members have this role. Remove them from it first: a role that someone still holds cannot be deleted.}}',
          { members: count }
        )}
        confirmText={
          <>
            <Users aria-hidden />
            {t(
              'confirm.role.showMembers',
              '{members, plural, one {Show its # member} other {Show its # members}}',
              { members: count }
            )}
          </>
        }
        handleConfirm={() => onShowMembers(role)}
      />
    )
  }

  return (
    <ConfirmDialog
      open={!!role}
      onOpenChange={onOpenChange}
      destructive
      title={title}
      desc={
        checking
          ? t('confirm.role.deleteChecking', 'Checking who has this role.')
          : count === undefined
            ? t(
                'confirm.role.deleteUnknown',
                'Who has this role could not be read. A role that someone still holds is not deleted. This cannot be undone.'
              )
            : t('confirm.role.deleteNobody', 'Nobody has this role now. This cannot be undone.')
      }
      confirmText={
        <>
          {isDeleting ? <Loader2 className="animate-spin" aria-hidden /> : <Trash2 aria-hidden />}
          {t('confirm.role.delete', 'Delete role')}
        </>
      }
      isLoading={isDeleting}
      disabled={checking}
      typeToConfirm={role && !checking ? confirmName(name, role.id) : undefined}
      handleConfirm={onDelete}
    />
  )
}
