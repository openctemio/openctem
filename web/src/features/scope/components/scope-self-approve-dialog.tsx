'use client'

/**
 * An owner approves their own pending scope entry when nobody else can
 * (RFC-054 §7): an organization with a single owner. The API decides
 * whether it is allowed (`approval.self_approval_available`); the dialog
 * asks for a reason; the shared re-verification dialog confirms it is the
 * owner with any way they sign in. It is audited at high severity and every
 * administrator is told.
 */

import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { ReasonConfirmDialog } from '@/features/shared/components/reason-confirm-dialog'
import { invalidateScopeAndZonesCache, selfApproveScopeTarget } from '../api/use-scope-api'
import type { ApiScopeTarget } from '../api/scope-api.types'
import { scopeErrorMessage } from '../lib/scope-codes'

interface ScopeSelfApproveDialogProps {
  entry: ApiScopeTarget | null
  onOpenChange: (open: boolean) => void
}

export function ScopeSelfApproveDialog({ entry, onOpenChange }: ScopeSelfApproveDialogProps) {
  const { t } = useTranslation()

  if (!entry) return null

  return (
    <ReasonConfirmDialog
      open
      onOpenChange={onOpenChange}
      title={t('scope.selfApprove.title', 'Approve your own entry')}
      description={t(
        'scope.selfApprove.description',
        'Nobody else in your organization can approve {pattern}. As an owner you may approve it yourself. This is recorded in the audit log and every administrator is told.',
        { pattern: entry.pattern ?? '' }
      )}
      reasonLabel={t('scope.selfApprove.reason', 'Why may it take effect without a second person?')}
      submitLabel={t('scope.selfApprove.submit', 'Approve')}
      onSubmit={async (reason) => {
        await selfApproveScopeTarget(entry.id ?? '', { reason })
        await invalidateScopeAndZonesCache()
        toast.success(
          t('scope.selfApprove.done', '{pattern} is in effect', { pattern: entry.pattern ?? '' })
        )
        onOpenChange(false)
      }}
      errorMessage={(err) =>
        scopeErrorMessage(t, err, t('scope.selfApprove.failed', 'Could not approve the entry.'))
      }
    />
  )
}
