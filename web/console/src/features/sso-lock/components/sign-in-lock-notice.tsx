'use client'

import { useState } from 'react'
import { Lock } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateTime, formatNumber } from '@/lib/app-locale'
import { AdminConfirmDialog } from '@console/features/admin-console/components/admin-confirm-dialog'
import { lockSignIn, unlockSignIn, useSignInLock } from '../api/use-sign-in-lock'

/**
 * Above an organization's sign-in connections while they are locked: who, when,
 * why, and unlocking. While they are not, locking them when no connection is on. A
 * lock that cannot be read says so.
 */
export function SignInLockNotice({
  tenantId,
  organization,
  canManage,
  connectionOn,
  onChanged,
}: {
  tenantId: string
  organization: string
  canManage: boolean
  /** Whether one of its connections is on; undefined while that is not known. */
  connectionOn: boolean | undefined
  onChanged: () => void
}) {
  const { t } = useTranslation()
  // The lock the dialog was opened for. It may be read again meanwhile, and then be
  // another one than the person read.
  const [unlocking, setUnlocking] = useState<{ at?: string } | null>(null)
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
  if (!lock) return null
  if (!lock.locked)
    return canManage && connectionOn === false ? (
      <LockSetup
        tenantId={tenantId}
        organization={organization}
        onDone={() => {
          void mutate()
          onChanged()
        }}
      />
    ) : null

  const at = lock.at ? formatDateTime(new Date(lock.at)) : ''
  return (
    <Alert data-testid="sso-locked">
      <Lock className="size-4" />
      <AlertTitle>{t('admin.ssoLock.locked', 'Locked')}</AlertTitle>
      <AlertDescription className="space-y-2">
        <p>
          {t(
            'admin.ssoLock.lockedWhat',
            'Nobody can add or turn on a connection, and directory provisioning is paused.'
          )}
        </p>
        {lock.turned_on_since?.map((c) => (
          <p key={`${c.provider} ${c.name ?? ''}`} className="break-words font-medium">
            {t(
              'admin.ssoLock.turnedOnSince',
              '{name} was turned on after the lock. Turn it off again.',
              { name: c.name || (c.provider === 'saml' ? 'SAML' : c.provider) }
            )}
          </p>
        ))}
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
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => setUnlocking({ at: lock.at })}
          >
            {t('admin.ssoLock.unlock', 'Unlock')}
          </Button>
        )}
      </AlertDescription>
      {unlocking && (
        <AdminConfirmDialog
          open
          onOpenChange={(o) => !o && setUnlocking(null)}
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
                'Its connections can be changed again, directory provisioning continues, and its owners are told. What is off stays off until it is proposed again and an owner approves.'
              )}
            </p>
          }
          onConfirm={async ({ reason, totp_code }) => {
            await unlockSignIn(tenantId, { reason, lockedAt: unlocking.at, totpCode: totp_code })
            toast.success(t('admin.ssoLock.unlocked', 'Unlocked.'))
            void mutate()
            onChanged()
          }}
        />
      )}
    </Alert>
  )
}

/**
 * "Lock sign-in setup": for when the dangerous connection was removed or turned off
 * already, so there is none to turn off with the lock.
 */
function LockSetup({
  tenantId,
  organization,
  onDone,
}: {
  tenantId: string
  organization: string
  onDone: () => void
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <div className="flex justify-end">
      <Button type="button" size="sm" variant="outline" onClick={() => setOpen(true)}>
        <Lock className="me-2 size-4" />
        {t('admin.ssoLock.lockSetup', 'Lock sign-in setup')}
      </Button>
      {open && (
        <AdminConfirmDialog
          open
          onOpenChange={setOpen}
          title={t('admin.ssoLock.lockSetupTitle', 'Lock the sign-in setup of {name}?', {
            name: organization,
          })}
          destructive
          requireCode
          confirmLabel={t('admin.ssoLock.lockSetup', 'Lock sign-in setup')}
          reasonPlaceholder={t('admin.ssoLock.reasonExample', 'Directory taken over, ticket 2231')}
          description={
            <p>
              {t(
                'admin.ssoLock.lockSetupWhat',
                'Nobody can add or turn on a connection until you unlock it. Open sessions of its single sign-on end now. Directory provisioning pauses while locked. Other sessions, API keys and AI connections keep working. Owners are told and see the reason.'
              )}
            </p>
          }
          onConfirm={async ({ reason, totp_code }) => {
            const done = await lockSignIn(tenantId, { reason, totpCode: totp_code })
            toast.success(
              t('admin.ssoLock.lockSetupDone', 'Locked. People signed out: {count}.', {
                count: formatNumber(done.signed_out),
              })
            )
            onDone()
          }}
        />
      )}
    </div>
  )
}
