'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { useTranslation } from '@/context/i18n-provider'

import { cancelOrganizationDeletionAction } from '../actions/local-auth-actions'

/**
 * An owner cancels the scheduled deletion of an organization: at sign-in, in
 * the organization picker and on the account's organizations page. It says
 * how it went; the caller decides what comes next from the answer.
 */
export function useCancelDeletion() {
  const { t } = useTranslation()
  const [busyId, setBusyId] = useState<string | null>(null)

  const cancel = async (org: { id: string; name: string }) => {
    setBusyId(org.id)
    const res = await cancelOrganizationDeletionAction(org.id)
    setBusyId(null)
    if (res.success) {
      toast.success(
        t('auth.pendingDeletion.cancelled', 'The deletion of {name} is cancelled.', {
          name: org.name,
        })
      )
    } else {
      toast.error(
        res.error || t('auth.pendingDeletion.cancelFailed', 'Could not cancel the deletion')
      )
    }
    return res
  }

  return { busyId, cancel }
}
