'use client'

import { useState } from 'react'
import { LogOut } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { signOut } from '@/lib/sign-out'
import { useAuthStore } from '@/stores/auth-store'

/**
 * "Sign out?" for the account space: confirming ends the session on the API
 * and clears the cookies. Shared by the header button and the phone menu,
 * which opens it after the menu has closed.
 */
export function AccountSignOutConfirm({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const [failed, setFailed] = useState(false)
  const clearAuth = useAuthStore((s) => s.clearAuth)

  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setFailed(false)
        onOpenChange(next)
      }}
      title={
        failed
          ? t('auth.signOut.failedTitle', 'You are still signed in')
          : t('auth.welcome.signOutTitle', 'Sign out?')
      }
      desc={
        failed
          ? t(
              'auth.signOut.failedBody',
              'The sign-out did not reach the server. Try again before you leave this computer.'
            )
          : t('auth.welcome.signOutDesc', 'You will need to sign in again to open your account.')
      }
      confirmText={
        failed ? t('auth.signOut.tryAgain', 'Try again') : t('auth.welcome.signOut', 'Sign out')
      }
      cancelBtnText={t('common.cancel', 'Cancel')}
      handleConfirm={async () => setFailed(!(await signOut('/login', clearAuth)))}
      className="sm:max-w-sm"
    />
  )
}

/** Sign out of the account space: the header button and its confirmation. */
export function AccountSignOut({
  className,
  asItem = false,
}: {
  className?: string
  /** Drawn as an item of the account rail, not as a framed button. */
  asItem?: boolean
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)

  return (
    <>
      <Button
        variant={asItem ? 'ghost' : 'outline'}
        className={cn(
          asItem &&
            'h-auto w-full justify-start gap-2.5 px-2.5 py-1.5 text-sm font-normal text-muted-foreground hover:text-foreground',
          className
        )}
        onClick={() => setOpen(true)}
      >
        <LogOut aria-hidden />
        {t('auth.welcome.signOut', 'Sign out')}
      </Button>
      <AccountSignOutConfirm open={open} onOpenChange={setOpen} />
    </>
  )
}
