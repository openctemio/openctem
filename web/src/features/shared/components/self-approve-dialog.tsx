'use client'

/**
 * An owner approves their own pending request (an exposure disposition or a
 * suppression rule) when nobody else in the organization can approve it.
 * The API decides whether that is allowed; this dialog asks for a reason and
 * the shared re-verification dialog confirms it is the owner, with any way
 * they sign in (passkey, security key, authenticator code or password). The
 * approval is audited at critical severity, and a refused attempt is audited
 * too.
 */

import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'

import { ReasonConfirmDialog } from './reason-confirm-dialog'

interface SelfApproveDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** What is being approved, shown in the description (plain text). */
  subject: string
  /** Sends the approval; throws on refusal. */
  onSubmit: (reason: string) => Promise<void>
}

export function SelfApproveDialog({
  open,
  onOpenChange,
  subject,
  onSubmit,
}: SelfApproveDialogProps) {
  const { t } = useTranslation()
  return (
    <ReasonConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('components.selfApprove.title', 'Approve your own request')}
      description={t(
        'components.selfApprove.description',
        'Nobody else in your organization can approve "{subject}". As the owner you may approve it yourself with a reason, after you confirm it is you. It is recorded in the audit log.',
        { subject }
      )}
      reasonLabel={t(
        'components.selfApprove.reason',
        'Why may it take effect without a second person?'
      )}
      maxLength={500}
      submitLabel={t('components.selfApprove.submit', 'Approve')}
      onSubmit={async (reason) => {
        await onSubmit(reason)
        onOpenChange(false)
      }}
      errorMessage={(err) =>
        getErrorMessage(err, t('components.selfApprove.failed', 'Could not approve the request.'))
      }
    />
  )
}
