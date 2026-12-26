/**
 * Sign Out Dialog Component
 *
 * Confirmation dialog for user logout
 * - Shows confirmation before logging out
 * - Preserves return URL for re-login
 */

'use client'

import { useState } from 'react'
import { useAuthStore } from '@/stores/auth-store'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { signOut, signOutOrSay } from '@/lib/sign-out'

// ============================================
// TYPES
// ============================================

interface SignOutDialogProps {
  /**
   * Whether the dialog is open
   */
  open: boolean

  /**
   * Callback when dialog open state changes
   */
  onOpenChange: (open: boolean) => void

  /**
   * Optional custom redirect URL after logout
   * If not provided, redirects to sign-in page
   */
  redirectTo?: string
}

// ============================================
// COMPONENT
// ============================================

export function SignOutDialog({ open, onOpenChange, redirectTo }: SignOutDialogProps) {
  const { t } = useTranslation()
  const clearAuth = useAuthStore((state) => state.clearAuth)
  // The sign-out did not reach the server: the dialog stays and says so.
  const [failed, setFailed] = useState(false)

  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setFailed(false)
        onOpenChange(next)
      }}
      title={failed ? t('auth.signOut.failedTitle', 'You are still signed in') : 'Sign out'}
      desc={
        failed
          ? t(
              'auth.signOut.failedBody',
              'The sign-out did not reach the server. Try again before you leave this computer.'
            )
          : 'Are you sure you want to sign out? You will need to sign in again to access your account.'
      }
      confirmText={failed ? t('auth.signOut.tryAgain', 'Try again') : 'Sign out'}
      cancelBtnText={t('common.cancel', 'Cancel')}
      destructive
      handleConfirm={async () => setFailed(!(await signOut(redirectTo || '/login', clearAuth)))}
      className="sm:max-w-sm"
    />
  )
}

// ============================================
// SIMPLE SIGN OUT BUTTON (No Dialog)
// ============================================

/**
 * Simple sign out button without confirmation dialog
 * Use this when you want immediate logout without confirmation
 */
export function SignOutButton({
  children,
  className,
  redirectTo,
}: {
  children?: React.ReactNode
  className?: string
  redirectTo?: string
}) {
  const clearAuth = useAuthStore((state) => state.clearAuth)
  const [isPending, setIsPending] = useState(false)

  const handleClick = async () => {
    setIsPending(true)
    if (!(await signOutOrSay(redirectTo || '/login', clearAuth))) setIsPending(false)
  }

  return (
    <button onClick={() => void handleClick()} className={className} disabled={isPending}>
      {isPending ? 'Signing out...' : children || 'Sign out'}
    </button>
  )
}
