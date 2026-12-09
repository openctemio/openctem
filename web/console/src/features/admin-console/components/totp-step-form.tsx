'use client'

import { useState, type FormEvent } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { TOTP_CODE_LENGTH, VerificationCodeInput } from '@/components/security'
import { useTranslation } from '@/context/i18n-provider'
import { adminVerifyMFA } from '../api/use-admin-session'
import { AdminApiError, WEBAUTHN_REQUIRED } from '@console/lib/admin-api/client'
import { TotpQrCode } from './totp-qr-code'
import type { AdminIdentity } from '../types'
import { BreakText } from '@/features/shared/components/break-text'

export interface TotpStep {
  status: 'mfa_required' | 'mfa_enrollment_required'
  otpauth_uri?: string
  secret?: string
}

/** Maps a console API error to a message for the sign-in pages. */
export function adminErrorMessage(
  e: unknown,
  fallback: string,
  tooMany = 'Too many attempts. Wait a minute and try again.'
): string {
  if (e instanceof AdminApiError) {
    if (e.status === 429) return tooMany
    return e.message || fallback
  }
  return fallback
}

/**
 * The console's second step (TOTP), shared by the password sign-in and the
 * identity-provider callback: enter the code, or on first use scan the QR code
 * and enter the first code to finish enrollment.
 */
export function TotpStepForm({
  step,
  onVerified,
  onSwitchAccount,
  onWebAuthnRequired,
  disabled,
}: {
  step: TotpStep
  onVerified: (admin: AdminIdentity) => void
  onSwitchAccount?: () => void
  /** The console refused the code: this administrator must use a security key. */
  onWebAuthnRequired?: () => void
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const enrolling = step.status === 'mfa_enrollment_required'

  const send = async (value: string) => {
    if (value.length !== TOTP_CODE_LENGTH || busy || disabled) return
    setBusy(true)
    setError(null)
    try {
      onVerified(await adminVerifyMFA(value))
    } catch (err) {
      if (err instanceof AdminApiError && err.code === WEBAUTHN_REQUIRED && onWebAuthnRequired) {
        setBusy(false)
        setCode('')
        onWebAuthnRequired()
        return
      }
      setError(
        adminErrorMessage(
          err,
          t('admin.login.invalidCode', 'Invalid or expired verification code'),
          t('admin.login.tooMany', 'Too many attempts. Wait a minute and try again.')
        )
      )
      setCode('')
      setBusy(false)
    }
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    void send(code)
  }

  return (
    <form method="post" onSubmit={submit} className="space-y-4">
      {enrolling && step.otpauth_uri && (
        <div className="space-y-3">
          <ol className="list-decimal space-y-1 ps-5 text-sm text-muted-foreground">
            <li>
              {t(
                'admin.login.enrollStep1',
                'Open an authenticator app on your phone or in your password manager.'
              )}
            </li>
            <li>
              {t('admin.login.enrollStep2', 'Scan this code, or enter the setup key by hand.')}
            </li>
            <li>{t('admin.login.enrollStep3', 'Enter the 6-digit code it shows.')}</li>
          </ol>
          <div className="flex justify-center">
            <TotpQrCode uri={step.otpauth_uri} />
          </div>
          {step.secret && (
            <div className="space-y-1 text-center">
              <p className="text-xs text-muted-foreground">
                {t('admin.login.setupKey', 'Setup key')}
              </p>
              <code className="block rounded bg-muted px-2 py-1 text-body tracking-wider [overflow-wrap:anywhere] select-all">
                <BreakText>{step.secret.match(/.{1,4}/g)?.join(' ')}</BreakText>
              </code>
            </div>
          )}
        </div>
      )}
      <VerificationCodeInput
        id="admin-code"
        label={t('components.verificationCode.label', 'Code from your authenticator app')}
        value={code}
        onChange={setCode}
        onComplete={(c) => void send(c)}
        disabled={busy || disabled}
        error={error}
        required
        autoFocus
      />
      <Button
        type="submit"
        className="w-full"
        disabled={busy || disabled || code.length !== TOTP_CODE_LENGTH}
      >
        {busy && <Loader2 className="me-2 size-4 animate-spin" />}
        {enrolling
          ? t('admin.login.finishSetup', 'Verify and finish setup')
          : t('admin.login.continue', 'Continue')}
      </Button>
      {onSwitchAccount && (
        <Button
          type="button"
          variant="ghost"
          className="w-full"
          disabled={busy || disabled}
          onClick={onSwitchAccount}
        >
          {t('admin.login.switchAccount', 'Sign in with a different account')}
        </Button>
      )}
    </form>
  )
}
