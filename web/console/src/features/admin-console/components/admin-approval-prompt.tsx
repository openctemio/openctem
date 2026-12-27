'use client'

import { useEffect, useRef, useState } from 'react'
import { Hourglass } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useTranslation } from '@/context/i18n-provider'
import { setAdminApprovalPrompt, type AdminApprovalNeeded } from '@console/lib/admin-api/client'
import { requestAdminApproval } from '../api/use-admin-approvals'
import { useAdminUsers } from '../api/use-admin-users'
import { useEmailSettings } from '../api/use-email-settings'
import { APPROVALS_PATH, approvalActionLabel, approvalTargetLabel } from '../lib/approvals'
import { AdminConfirmDialog } from './admin-confirm-dialog'
import { useAdminOrNull } from './admin-console-shell'

/**
 * The console's one four-eyes dialog. A catastrophic action refused with
 * SECOND_APPROVAL_REQUIRED opens it: the administrator asks another super
 * admin with a reason, or sees that their request is still waiting. After the
 * approval they repeat the action, which spends it. Mounted once by the
 * console shell.
 */
export function AdminApprovalPrompt() {
  const [needed, setNeeded] = useState<AdminApprovalNeeded | null>(null)

  useEffect(() => {
    setAdminApprovalPrompt((n) => setNeeded(n))
    return () => setAdminApprovalPrompt(null)
  }, [])

  if (!needed) return null
  return (
    <ApprovalDialog
      // Another action starts anew, whatever the dialog said about the last one.
      key={`${needed.action} ${needed.target}`}
      needed={needed}
      onClose={() => setNeeded(null)}
    />
  )
}

/**
 * The owners who can approve now, by e-mail: active, have opened the console
 * with a password of their own, and neither the asker nor an emergency account.
 * Empty when that is not known, or when the list has more pages than the one read.
 */
function useOtherOwners(enabled: boolean): string[] {
  const me = useAdminOrNull()
  const { data } = useAdminUsers(1, enabled)
  if (!data || data.total_pages > 1) return []
  return data.data
    .filter(
      (a) =>
        a.is_active &&
        a.role === 'super_admin' &&
        !a.is_break_glass &&
        !!a.last_used_at &&
        !a.password_change_required &&
        a.id !== me?.id
    )
    .map((a) => a.email)
}

function ApprovalDialog({ needed, onClose }: { needed: AdminApprovalNeeded; onClose: () => void }) {
  const [sent, setSent] = useState(false)
  // Read by the ask form's close, which runs before this renders again.
  const sentNow = useRef(false)

  if (needed.pending_approval_id || sent) {
    return <WaitingDialog needed={needed} justSent={sent} onClose={onClose} />
  }
  return (
    <AskDialog
      needed={needed}
      onSent={() => {
        sentNow.current = true
        setSent(true)
        needed.onSent?.()
      }}
      onClose={() => {
        if (!sentNow.current) onClose()
      }}
    />
  )
}

/** The request is with the other owners: says to whom it went and what comes next. */
function WaitingDialog({
  needed,
  justSent,
  onClose,
}: {
  needed: AdminApprovalNeeded
  justSent: boolean
  onClose: () => void
}) {
  const { t } = useTranslation()
  // The other owners get an e-mail only where a mail server is set up. While
  // that is not known, nothing is said about it.
  const { data: mail } = useEmailSettings()
  const mailed = mail?.enabled === true
  const owners = useOtherOwners(true)
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Hourglass className="size-5" />
            {justSent
              ? t('admin.approvals.prompt.sentTitle', 'Request sent')
              : t('admin.approvals.prompt.waitingTitle', 'Waiting for another platform owner')}
          </DialogTitle>
          <DialogDescription asChild>
            <div className="space-y-2 text-body text-muted-foreground">
              <p className="break-words">
                {t('admin.approvals.prompt.request', '{action}: {target}.', {
                  action: approvalActionLabel(needed.action, t),
                  target: approvalTargetLabel(needed, t),
                })}
              </p>
              <p className="break-words">
                {owners.length > 0
                  ? t('admin.approvals.prompt.sentTo', 'Your request went to {owners}.', {
                      owners: owners.join(', '),
                    })
                  : t(
                      'admin.approvals.prompt.sentToOwners',
                      'Your request went to the other platform owners.'
                    )}{' '}
                {mailed
                  ? t(
                      'admin.approvals.prompt.whereMailed',
                      'They see it under Security > Approvals and were told by email.'
                    )
                  : t('admin.approvals.prompt.where', 'They see it under Security > Approvals.')}
              </p>
              <p>
                {t(
                  'admin.approvals.prompt.next',
                  'One approval is enough. Then repeat the action within 24 hours of your request; the approval works once.'
                )}
              </p>
            </div>
          </DialogDescription>
        </DialogHeader>
        <DialogBody />
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t('admin.approvals.close', 'Close')}
          </Button>
          {!needed.keepPage && (
            <Button asChild onClick={onClose}>
              <Link href={APPROVALS_PATH}>
                {t('admin.approvals.prompt.open', 'Open approvals')}
              </Link>
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function AskDialog({
  needed,
  onSent,
  onClose,
}: {
  needed: AdminApprovalNeeded
  onSent: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  return (
    <AdminConfirmDialog
      reasonPlaceholder={t(
        'admin.approvals.prompt.reasonPlaceholder',
        'Why this needs a second platform owner now, change 2231'
      )}
      open
      onOpenChange={(open) => !open && onClose()}
      title={t('admin.approvals.prompt.title', 'Another platform owner must approve')}
      description={
        <p>
          {t(
            'admin.approvals.prompt.what',
            '{action}: {target}. Another platform owner must approve this before it runs. When they have, repeat the action within 24 hours; the approval works once.',
            {
              action: approvalActionLabel(needed.action, t),
              target: approvalTargetLabel(needed, t),
            }
          )}
        </p>
      }
      confirmLabel={t('admin.approvals.prompt.ask', 'Ask for approval')}
      initialReason={needed.reason}
      onConfirm={async ({ reason }) => {
        await requestAdminApproval({ action: needed.action, target: needed.target, reason })
        onSent()
      }}
    />
  )
}
