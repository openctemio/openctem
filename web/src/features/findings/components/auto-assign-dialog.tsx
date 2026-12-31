'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { post } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'

interface AutoAssignResult {
  /** Given to a person: the primary owner, else the secondary one. */
  assigned: number
  by_owner: Record<string, number>
  secondary: number
  /** Given to the owning team (no user owner). */
  to_team: number
  /** No owner at all: left in the "No owner" queue. */
  unassigned: number
}

interface AutoAssignDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess?: () => void
}

export function AutoAssignDialog({ open, onOpenChange, onSuccess }: AutoAssignDialogProps) {
  const { t } = useTranslation()
  const router = useRouter()
  const [isSubmitting, setIsSubmitting] = useState(false)

  const handleAssign = async () => {
    setIsSubmitting(true)
    try {
      const data = await post<AutoAssignResult>('/api/v1/findings/actions/assign-to-owners', {
        filter: {
          // Assign unassigned critical+high findings
        },
      })

      // The "No owner" queue: findings whose asset has no owner at all.
      const noOwner =
        data.unassigned > 0
          ? {
              label: t('findings.autoAssign.show', 'Show'),
              onClick: () => router.push('/findings?no_owner=true'),
            }
          : undefined
      const notes = [
        data.to_team > 0
          ? t('findings.autoAssign.toTeam', '{count} to a team', { count: data.to_team })
          : '',
        data.unassigned > 0
          ? t('findings.autoAssign.noOwner', '{count} findings have no asset owner', {
              count: data.unassigned,
            })
          : '',
      ].filter(Boolean)
      const description = notes.length ? notes.join('. ') : undefined
      const assigned = data.assigned + (data.to_team ?? 0)
      if (!assigned) {
        // Nothing assigned is never a success toast.
        toast.warning(t('findings.autoAssign.none', 'No findings were assigned'), {
          description,
          action: noOwner,
        })
      } else {
        toast.success(
          t('findings.autoAssign.assigned', '{count} findings assigned', { count: assigned }),
          { description, action: noOwner }
        )
      }

      onSuccess?.()
      onOpenChange(false)
    } catch (error) {
      toast.error(getErrorMessage(error, t('findings.autoAssign.failed', 'Failed to auto-assign')))
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('findings.autoAssign.title', 'Assign unassigned findings to their asset owners?')}
      desc={t(
        'findings.autoAssign.description',
        'Each finding goes to the primary owner of its asset, else the secondary owner, else the owning team. Work starts on confirmed findings given to a person: linked tickets and automations follow. Findings with no owner stay in the No owner list.'
      )}
      confirmText={
        isSubmitting ? (
          <>
            <Loader2 className="me-2 h-4 w-4 animate-spin" />
            {t('findings.autoAssign.assigning', 'Assigning...')}
          </>
        ) : (
          t('findings.autoAssign.submit', 'Assign to owners')
        )
      }
      isLoading={isSubmitting}
      handleConfirm={handleAssign}
    />
  )
}

export default AutoAssignDialog
