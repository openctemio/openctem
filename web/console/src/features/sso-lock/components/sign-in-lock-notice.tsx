'use client'

import { useState } from 'react'
import { Lock } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateTime } from '@/lib/app-locale'
import { AdminConfirmDialog } from '@console/features/admin-console/components/admin-confirm-dialog'
import { unlockSignIn, useSignInLock } from '../api/use-sign-in-lock'

/**
 * Above an organization's sign-in connections while they are locked: who, when,
 * why, and unlocking. Nothing when they are not; a lock that cannot be read says so.
 */
export function SignInLockNotice({
  tenantId,
  organization,
  canManage,
  onChanged,
}: {
  tenantId: string
  organization: string
  canManage: boolean
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const { data: lock, error, mutate } = useSignInLock(tenantId)

  if (error && !lock)
    return (
      <Alert variant="destructive">
        <AlertDescription>
          {t(
            'admin.ssoLock.unreadable',
            'Whether sign-in is locked could not be read. Reload the page.'
          )}
        </AlertDescription>
      </Alert>
    )
  if (!lock?.locked) return null

  const at = lock.at ? formatDateTime(new Date(lock.at)) : ''
  return (
    <Alert data-testid="sso-locked">
      <Lock className="size-4" />
      <AlertTitle>{t('admin.ssoLock.locked', 'Locked')}</AlertTitle>
      <AlertDescription className="space-y-2">
        <p>{t('admin.ssoLock.lockedWhat', 'Owners cannot add or turn on any connection.')}</p>
        <p className="break-words">
          {lock.by
            ? t('admin.ssoLock.lockedBy', '{by}, {at}: {reason}', {
                by: lock.by,
                at,
                reason: lock.reason ?? '',
              })
            : t('admin.ssoLock.lockedAt', '{at}: {reason}', { at, reason: lock.reason ?? '' })}
        </p>
        {canManage && (
          <Button type="button" size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t('admin.ssoLock.unlock', 'Unlock')}
          </Button>
        )}
      </AlertDescription>
      {open && (
        <AdminConfirmDialog
          open
          onOpenChange={setOpen}
          title={t('admin.ssoLock.unlockTitle', 'Unlock sign-in of {name}?', {
            name: organization,
          })}
          confirmLabel={t('admin.ssoLock.unlock', 'Unlock')}
          requireCode
          reasonPlaceholder={t(
            'admin.ssoLock.unlockReasonExample',
            'Directory is safe again, ticket 2231'
          )}
          description={
            <p>
              {t(
                'admin.ssoLock.unlockWhat',
                'Its owners can change connections again and are told. What is off stays off until an owner turns it on.'
              )}
            </p>
          }
          onConfirm={async ({ reason, totp_code }) => {
            await unlockSignIn(tenantId, reason, totp_code)
            toast.success(t('admin.ssoLock.unlocked', 'Unlocked.'))
            void mutate()
            onChanged()
          }}
        />
      )}
    </Alert>
  )
}
