'use client'

import { useState, type FormEvent } from 'react'
import { KeyRound, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { AccountNameField } from '@/components/account-name-field'
import { PasswordInput } from '@/components/password-input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { usePasswordPolicy } from '@/features/auth/api/use-auth-providers'
import { PasswordPolicyHint } from '@/features/auth/components/password-policy-hint'
import { passwordPolicyIssue } from '@/features/auth/lib/password-policy'
import { adminChangePassword } from '../api/use-admin-session'
import { adminErrorMessage } from './totp-step-form'
import type { AdminIdentity } from '../types'

/**
 * Shown instead of the console while the administrator still has the
 * temporary password they were provisioned with (bootstrap-admin or "New
 * administrator"). The API refuses every other console call until it is
 * changed. Changing it ends every session, so the administrator signs in again.
 */
export function ChangePasswordGate({ admin }: { admin: AdminIdentity }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const passwordPolicy = usePasswordPolicy()
  const { t } = useTranslation()

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (next !== confirm) {
      setError(t('admin.changePassword.mismatch', 'The new passwords do not match.'))
      return
    }
    if (next === current) {
      setError(
        t(
          'admin.changePassword.sameAsTemporary',
          'Choose a password different from the temporary one.'
        )
      )
      return
    }
    const issue = passwordPolicy && passwordPolicyIssue(next, passwordPolicy)
    if (issue) {
      setError(issue)
      return
    }
    setBusy(true)
    try {
      await adminChangePassword(current, next)
      toast.success(
        t('admin.changePassword.done', 'Password changed. Sign in again with your new password.')
      )
      // Every session of the account ended: sign in to the console again.
      window.location.replace('/login')
    } catch (err) {
      setError(
        adminErrorMessage(
          err,
          t('admin.changePassword.failed', 'The password could not be changed'),
          t
        )
      )
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-svh items-center justify-center px-4 py-8">
      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <KeyRound className="size-5 text-muted-foreground" />
            {t('admin.changePassword.title', 'Change your temporary password')}
          </CardTitle>
          <CardDescription>
            {t(
              'admin.changePassword.description',
              '{email} was given a temporary password. Choose your own before using the console. You will sign in again afterwards.',
              { email: admin.email }
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form method="post" onSubmit={submit} className="space-y-4">
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <AccountNameField email={admin.email} />
            <div className="space-y-2">
              <Label htmlFor="pw-current">
                {t('admin.changePassword.current', 'Temporary password')}
              </Label>
              <PasswordInput
                id="pw-current"
                autoComplete="current-password"
                required
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="pw-new">{t('admin.changePassword.new', 'New password')}</Label>
              <PasswordInput
                id="pw-new"
                autoComplete="new-password"
                choosing
                required
                aria-describedby="pw-new-policy"
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
              <PasswordPolicyHint id="pw-new-policy" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="pw-confirm">
                {t('admin.changePassword.confirm', 'Confirm new password')}
              </Label>
              <PasswordInput
                id="pw-confirm"
                autoComplete="new-password"
                required
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </div>
            <Button type="submit" className="w-full" disabled={busy}>
              {busy && <Loader2 className="me-2 size-4 animate-spin" />}
              {t('admin.changePassword.submit', 'Change password')}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  )
}
