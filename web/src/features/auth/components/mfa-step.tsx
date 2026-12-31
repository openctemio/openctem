/**
 * Second login step.
 *
 * - purpose "verify": the user has 2FA on; ask for an authenticator code or a
 *   backup code.
 * - purpose "enroll": an organization the user belongs to requires 2FA and the
 *   user has not set it up; enroll an authenticator, show the backup codes
 *   once, then continue.
 *
 * The challenge itself lives in an httpOnly cookie set by loginAction; this
 * component never sees it.
 */

'use client'

import { useEffect, useRef, useState, useTransition } from 'react'
import { ArrowLeft, Loader2 } from 'lucide-react'

import { EntryBanner, EntryHeader } from '@/components/entry'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  ACCOUNT_RECOVERY_CODE,
  AuthenticatorSetup,
  RecoveryCodesPanel,
  TOTP_CODE_LENGTH,
  VerificationCodeInput,
  wrongSetupCodeText,
} from '@/components/security'
import { useTranslation } from '@/context/i18n-provider'
import {
  authErrorText,
  lockedUntilVars,
  retryAfterVars,
  UNREACHABLE,
} from '@/features/auth/lib/auth-error-codes'
import { answerOrUnreachable } from '@/features/auth/lib/answer-or-unreachable'
import type { Translate } from '@/lib/api/error-message'

import {
  cancelMfaAction,
  confirmMfaEnrollmentAction,
  finishMfaEnrollmentAction,
  startMfaEnrollmentAction,
  verifyMfaAction,
  type LoginResult,
  type MfaEnrollmentStart,
  type MfaPurpose,
} from '../actions/local-auth-actions'

interface MfaStepProps {
  purpose: MfaPurpose
  /** Called with a completed login result (session issued). */
  onDone: (result: LoginResult) => void
  /** Back to the password form, optionally with a reason to show. */
  onCancel: (message?: string) => void
  /** Organizations that require the second factor (enroll), named on the screen. */
  orgs?: string[]
  /** Label of the back button (default: back to sign in). */
  backLabel?: string
  /**
   * Level of the step's title: 1 where the step is the page's only title (the
   * sign-in card hides its own while a step shows), 2 under a page title.
   */
  headingLevel?: 1 | 2
  /**
   * The page above already shows the setup title and why it is needed: the
   * enroll step then shows only how to scan the code and the organizations
   * that require it, so the title does not appear twice.
   */
  pageTitled?: boolean
}

// The challenge expired, was used up, or the cookie is gone: only a fresh
// password login helps.
const RESTART_CODES: ReadonlySet<string> = new Set([
  'MFA_CHALLENGE_INVALID',
  'SESSION_EXPIRED',
  'SESSION_REVOKED',
  'TOKEN_INVALID',
  'REFRESH_TOKEN_INVALID',
  'REFRESH_TOKEN_EXPIRED',
])

/** The words for a failed step, from the API's code. */
function stepError(
  result: { code?: string; lockedUntil?: string; retryAfter?: string },
  t: Translate,
  fallbackKey: string,
  fallback: string
): { msg: string; restart: boolean } {
  return {
    msg: authErrorText(
      result.code,
      t,
      t(fallbackKey, fallback),
      lockedUntilVars(result.lockedUntil) ?? retryAfterVars(result.retryAfter)
    ),
    restart: !!result.code && RESTART_CODES.has(result.code),
  }
}

/**
 * A completed second factor: the session was issued, or the only memberships
 * left are organizations waiting for deletion that the user owns (the login
 * form then offers to cancel the deletion). Both only happen after the API
 * accepted the second factor.
 */
function isCompleted(result: LoginResult): boolean {
  return result.success || (result.pendingDeletion?.length ?? 0) > 0
}

export function MfaStep({
  purpose,
  onDone,
  onCancel,
  orgs,
  backLabel,
  headingLevel = 2,
  pageTitled = false,
}: MfaStepProps) {
  return purpose === 'enroll' ? (
    <EnrollStep
      onDone={onDone}
      onCancel={onCancel}
      orgs={orgs}
      backLabel={backLabel}
      headingLevel={headingLevel}
      pageTitled={pageTitled}
    />
  ) : (
    <VerifyStep
      onDone={onDone}
      onCancel={onCancel}
      backLabel={backLabel}
      headingLevel={headingLevel}
      pageTitled={pageTitled}
    />
  )
}

/** "Required by Acme" or "Required by Acme and 2 more". */
function RequiredBy({ orgs }: { orgs?: string[] }) {
  const { t } = useTranslation()
  if (!orgs || orgs.length === 0) return null
  const [first, ...rest] = orgs
  return (
    <p className="text-dense text-foreground font-medium">
      {rest.length === 0
        ? t('auth.mfa.requiredBy', undefined, { org: first })
        : t('auth.mfa.requiredByMore', undefined, { org: first, count: rest.length })}
    </p>
  )
}

function BackButton({ onCancel, label }: { onCancel: () => void; label?: string }) {
  const { t } = useTranslation()
  return (
    <Button
      type="button"
      variant="ghost"
      onClick={async () => {
        try {
          await cancelMfaAction()
        } catch {
          // No connection: go back all the same. The next sign-in replaces the challenge.
        }
        onCancel()
      }}
    >
      <ArrowLeft className="h-4 w-4" />
      {label ?? t('auth.common.backToSignIn', 'Back to sign in')}
    </Button>
  )
}

function VerifyStep({
  onDone,
  onCancel,
  backLabel,
  headingLevel = 2,
  pageTitled = false,
}: Omit<MfaStepProps, 'purpose' | 'orgs'>) {
  const { t } = useTranslation()
  const [useRecovery, setUseRecovery] = useState(false)
  const [value, setValue] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [isPending, startTransition] = useTransition()

  const complete = (code: string) =>
    code.length === (useRecovery ? ACCOUNT_RECOVERY_CODE.length : TOTP_CODE_LENGTH)
  const canSubmit = complete(value)

  function send(code: string) {
    if (!complete(code) || isPending) return
    setError(null)
    startTransition(async () => {
      const result: LoginResult = await answerOrUnreachable(
        verifyMfaAction(useRecovery ? { recoveryCode: code } : { code })
      )
      if (isCompleted(result)) {
        onDone(result)
        return
      }
      const { msg, restart } = stepError(result, t, 'auth.mfa.verifyFailed', 'Verification failed')
      if (restart) {
        onCancel(msg)
        return
      }
      setError(msg)
      setValue('')
    })
  }

  function submit(e: React.FormEvent) {
    e.preventDefault()
    send(value)
  }

  return (
    <form
      method="post"
      onSubmit={submit}
      data-entry-step="verify"
      className="flex flex-col gap-3.5"
      aria-label={t('auth.mfa.verifyFormLabel', 'Two-factor verification')}
    >
      {pageTitled ? (
        // The page above already names the step: only the hint here.
        <p className="text-body text-muted-foreground">
          {useRecovery
            ? t('auth.mfa.recoveryHint', 'Enter one of your backup codes; each works once.')
            : t('auth.mfa.codeHint', 'Enter the 6-digit code from your authenticator app.')}
        </p>
      ) : (
        <EntryHeader
          level={headingLevel}
          title={t('auth.mfa.title', 'Two-factor authentication')}
          description={
            useRecovery
              ? t('auth.mfa.recoveryHint', 'Enter one of your backup codes; each works once.')
              : t('auth.mfa.codeHint', 'Enter the 6-digit code from your authenticator app.')
          }
        />
      )}

      <VerificationCodeInput
        key={useRecovery ? 'recovery' : 'totp'}
        id="mfa-code"
        label={
          useRecovery
            ? t('auth.mfa.recoveryCodeLabel', 'Backup code')
            : t('auth.mfa.codeLabel', 'Authentication code')
        }
        mode={useRecovery ? 'alphanumeric' : 'numeric'}
        length={useRecovery ? ACCOUNT_RECOVERY_CODE.length : TOTP_CODE_LENGTH}
        groups={useRecovery ? [...ACCOUNT_RECOVERY_CODE.groups] : undefined}
        autoFocus
        value={value}
        onChange={setValue}
        onComplete={send}
        disabled={isPending}
        error={error}
      />

      <Button type="submit" variant="signal" disabled={!canSubmit || isPending}>
        {isPending && <Loader2 className="h-4 w-4 animate-spin" />}
        {t('auth.mfa.verify', 'Verify')}
      </Button>

      <Button
        type="button"
        variant="outline"
        onClick={() => {
          setUseRecovery((v) => !v)
          setValue('')
          setError(null)
        }}
      >
        {useRecovery
          ? t('auth.mfa.useApp', 'Use your authenticator app instead')
          : t('auth.mfa.useRecovery', 'Use a backup code instead')}
      </Button>

      <BackButton onCancel={() => onCancel()} label={backLabel} />
    </form>
  )
}

function EnrollStep({
  onDone,
  onCancel,
  orgs,
  backLabel,
  headingLevel = 2,
  pageTitled = false,
}: Omit<MfaStepProps, 'purpose'>) {
  const { t } = useTranslation()
  // Read through a ref so the start-once effect below does not depend on t.
  const startFailedRef = useRef(
    t('auth.mfa.startFailed', 'Could not start two-factor setup. Please sign in again.')
  )
  const tRef = useRef(t)
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [finished, setFinished] = useState<LoginResult | null>(null)
  const [saved, setSaved] = useState(false)
  const [isPending, startTransition] = useTransition()

  // This browser gets the same secret again for 15 minutes, but each start
  // counts against the sign-in step, so it runs exactly once (React StrictMode
  // runs effects twice in development).
  // onCancel is read through a ref so a new callback identity from the parent
  // never restarts enrollment.
  const started = useRef(false)
  const onCancelRef = useRef(onCancel)
  useEffect(() => {
    onCancelRef.current = onCancel
  }, [onCancel])
  useEffect(() => {
    if (started.current) return
    started.current = true
    answerOrUnreachable(startMfaEnrollmentAction()).then((res: MfaEnrollmentStart) => {
      if (res.success && res.secret && res.otpauthUri) {
        setSetup({ secret: res.secret, uri: res.otpauthUri })
      } else {
        onCancelRef.current(
          authErrorText(
            res.code,
            tRef.current,
            startFailedRef.current,
            retryAfterVars(res.retryAfter)
          )
        )
      }
    })
  }, [])

  function sendCode(value: string) {
    if (value.length !== TOTP_CODE_LENGTH || !setup || isPending) return
    setError(null)
    startTransition(async () => {
      const result: LoginResult = await answerOrUnreachable(confirmMfaEnrollmentAction(value))
      if (result.success) {
        setFinished(result)
        return
      }
      const { msg, restart } = stepError(result, t, 'auth.mfa.verifyFailed', 'Verification failed')
      if (restart) {
        onCancel(msg)
        return
      }
      setError(result.code === 'MFA_CODE_INVALID' ? wrongSetupCodeText(t, setup.uri) : msg)
      setCode('')
    })
  }

  function confirm(e: React.FormEvent) {
    e.preventDefault()
    if (code.length !== TOTP_CODE_LENGTH) {
      // Say what is missing instead of greying the button out at rest.
      setError(t('auth.mfa.codeIncomplete', 'Enter the 6-digit code from your authenticator app.'))
      return
    }
    sendCode(code)
  }

  if (finished) {
    return (
      <div data-entry-step="recovery-codes" className="flex flex-col gap-3.5">
        <EntryHeader
          level={headingLevel}
          title={t('auth.mfa.saveCodesTitle', 'Save your backup codes')}
          description={t(
            'auth.mfa.saveCodesBody',
            'Two-factor authentication is on. If you lose your authenticator, a backup code is the only way back into your account.'
          )}
        />
        <RecoveryCodesPanel
          codes={finished.recoveryCodes ?? []}
          accountLabel={finished.user?.email}
        />
        <div className="flex items-center gap-2">
          <Checkbox
            id="codes-saved"
            checked={saved}
            onCheckedChange={(v) => setSaved(v === true)}
          />
          <Label htmlFor="codes-saved" className="font-normal">
            {t('auth.mfa.codesSaved', 'I have saved my backup codes')}
          </Label>
        </div>
        {error && <EntryBanner tone="danger">{error}</EntryBanner>}
        <Button
          type="button"
          variant="signal"
          disabled={!saved || isPending}
          onClick={() =>
            startTransition(async () => {
              setError(null)
              const result: LoginResult = await answerOrUnreachable(finishMfaEnrollmentAction())
              if (isCompleted(result)) {
                onDone(result)
              } else if (result.code === UNREACHABLE) {
                // The codes are shown only here: stay, and try again.
                setError(authErrorText(result.code, t, ''))
              } else {
                onCancel(
                  authErrorText(
                    result.code,
                    t,
                    t('auth.mfa.verifyFailed', 'Verification failed'),
                    retryAfterVars(result.retryAfter)
                  )
                )
              }
            })
          }
        >
          {isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          {t('auth.mfa.continue', 'Continue')}
        </Button>
      </div>
    )
  }

  return (
    <form
      method="post"
      onSubmit={confirm}
      data-entry-step="enroll"
      className="flex flex-col gap-3.5"
      aria-label={t('auth.mfa.enrollTitle', 'Set up two-factor authentication')}
    >
      {pageTitled ? (
        <div className="text-body text-muted-foreground space-y-1">
          <p>
            {t(
              'auth.mfa.enrollScan',
              'Scan the QR code with an authenticator app, then enter the 6-digit code it shows.'
            )}
          </p>
          <RequiredBy orgs={orgs} />
        </div>
      ) : (
        <EntryHeader
          level={headingLevel}
          title={t('auth.mfa.enrollTitle', 'Set up two-factor authentication')}
          description={
            <>
              <p>
                {t(
                  'auth.mfa.enrollBody',
                  'Your organization requires two-factor authentication. Scan the QR code with an authenticator app, then enter the 6-digit code it shows.'
                )}
              </p>
              <RequiredBy orgs={orgs} />
            </>
          }
        />
      )}

      {setup ? (
        <AuthenticatorSetup uri={setup.uri} secret={setup.secret} />
      ) : (
        <Skeleton className="mx-auto h-44 w-44" />
      )}

      <VerificationCodeInput
        id="enroll-code"
        label={t('auth.mfa.codeLabel', 'Authentication code')}
        value={code}
        onChange={setCode}
        onComplete={sendCode}
        disabled={!setup || isPending}
        error={error}
      />

      <Button type="submit" variant="signal" disabled={!setup || isPending}>
        {isPending && <Loader2 className="h-4 w-4 animate-spin" />}
        {t('auth.mfa.turnOn', 'Turn on and continue')}
      </Button>

      <BackButton onCancel={() => onCancel()} label={backLabel} />
    </form>
  )
}
