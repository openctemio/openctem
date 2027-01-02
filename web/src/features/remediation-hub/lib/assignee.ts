'use client'

import { useCallback } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useDisplayUser } from '@/hooks/use-display-user'

/** Who does a piece of work: ids, and the display names the server sends. */
export interface Assignees {
  userId?: string | null
  userName?: string | null
  groupId?: string | null
  groupName?: string | null
}

type Lookup = {
  user: (id?: string) => string | undefined
  group: (id?: string) => string | undefined
}

/**
 * The words for a task's or campaign's assignees: "You" for the reader, the
 * name when there is one, "Assigned" when there is an assignee nobody may
 * name, and "Unassigned" only when there is none. Names come with the record,
 * so a reader without the member list sees them too; `lookup` fills in for a
 * record that carries ids only.
 */
export function useAssigneeLabel() {
  const { t } = useTranslation()
  const me = useDisplayUser()?.id
  return useCallback(
    (who: Assignees, lookup?: Lookup) => {
      const assigned = t('remediationHub.owner.assigned', 'Assigned')
      const words = [
        who.userId &&
          (who.userId === me
            ? t('remediationHub.owner.you', 'You')
            : who.userName || lookup?.user(who.userId) || assigned),
        who.groupId && (who.groupName || lookup?.group(who.groupId) || assigned),
      ].filter((x): x is string => !!x)
      return [...new Set(words)].join(', ') || t('remediationHub.owner.unassigned', 'Unassigned')
    },
    [t, me]
  )
}

/** The assignees of a task as the API returns it. */
export function taskAssignees(task: {
  assignee_user_id?: string
  assignee_name?: string
  assignee_group_id?: string
  assignee_group_name?: string
}): Assignees {
  return {
    userId: task.assignee_user_id,
    userName: task.assignee_name,
    groupId: task.assignee_group_id,
    groupName: task.assignee_group_name,
  }
}
