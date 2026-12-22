'use client'

import { useEffect, useState } from 'react'
import { Hourglass } from 'lucide-react'
import { toast } from 'sonner'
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
import { useEmailSettings } from '../api/use-email-settings'
import { approvalActionLabel, approvalTargetLabel } from '../lib/approvals'
import { AdminConfirmDialog } from './admin-confirm-dialog'

/** Security > Approvals. */
export const APPROVALS_PATH = '/security/approvals'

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
  return <ApprovalDialog needed={needed} onClose={() => setNeeded(null)} />
}

function ApprovalDialog({ needed, onClose }: { needed: AdminApprovalNeeded; onClose: () => void }) {
  const { t } = useTranslation()
  // The other owners get an e-mail only where a mail server is set up. While
  // that is not known, nothing is said about it.
  const { data: mail } = useEmailSettings()
  const mailed = mail?.enabled === true
  const what = (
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
  )

  if (needed.pending_approval_id) {
    return (
      <Dialog open onOpenChange={(open) => !open && onClose()}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Hourglass className="size-5" />
              {t('admin.approvals.prompt.waitingTitle', 'Waiting for a second administrator')}
            </DialogTitle>
            <DialogDescription asChild>
              <div className="space-y-2 text-sm text-muted-foreground">
                {what}
                <p>
                  {mailed
                    ? t(
                        'admin.approvals.prompt.waitingMailed',
                        'You already asked. Another platform owner can approve it under Security > Approvals; they were told by email.'
                      )
                    : t(
                        'admin.approvals.prompt.waiting',
                        'You already asked. Another platform owner can approve it under Security > Approvals.'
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
            <Button asChild onClick={onClose}>
              <Link href={APPROVALS_PATH}>
                {t('admin.approvals.prompt.open', 'Open approvals')}
              </Link>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    )
  }

  return (
    <AdminConfirmDialog
      reasonPlaceholder={t(
        'admin.approvals.prompt.reasonPlaceholder',
        'Why this needs a second super admin now, change 2231'
      )}
      open
      onOpenChange={(open) => !open && onClose()}
      title={t('admin.approvals.prompt.title', 'Another platform owner must approve')}
      description={what}
      confirmLabel={t('admin.approvals.prompt.ask', 'Ask for approval')}
      onConfirm={async ({ reason }) => {
        await requestAdminApproval({ action: needed.action, target: needed.target, reason })
        toast.success(
          mailed
            ? t(
                'admin.approvals.prompt.askedMailed',
                'Another platform owner can approve it now; they were told by email.'
              )
            : t(
                'admin.approvals.prompt.asked',
                'Another platform owner can approve it now under Security > Approvals.'
              )
        )
      }}
    />
  )
}
