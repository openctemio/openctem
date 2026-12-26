'use client'

import { useEffect, useId, useState, useSyncExternalStore, type FormEvent } from 'react'
import { Loader2, ShieldCheck } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { PasswordInput } from '@/components/password-input'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { adminIdPInfo, adminSignIn } from '@console/features/admin-console/api/use-admin-session'
import { SIGN_OUT_UNCONFIRMED } from '@/lib/sign-out-reason'
import { AdminApiError } from '@console/lib/admin-api/client'
import { adminErrorMessage } from '@console/features/admin-console/components/totp-step-form'
import { SecondFactorStep } from '@console/features/admin-console/components/second-factor-step'
import { IdPSignInButton } from '@console/features/admin-console/components/idp-sign-in-button'
import { TurnstileWidget } from '@/features/auth/components/turnstile-widget'
import { useAuthProviders } from '@/features/auth/api/use-auth-providers'
import { nextFromLocation } from '@console/features/admin-console/lib/console-navigation'
import type { AdminIdPInfo, AdminLoginResult } from '@console/features/admin-console/types'

/**
 * Platform administrator sign-in (RFC-022). The console signs in on its own,
 * on its own origin, with no tenant session involved:
 * - the account's email and password, then the code from the console
 *   authenticator (or its enrollment on first use);
 * - or the administrators' own identity provider, when one is configured
 *   (never an organization's): the browser goes to the IdP and comes back to
 *   /login/callback.
 */

/** No store to watch: useSyncExternalStore here only tells server from client. */
const noopSubscribe = () => () => {}

export default function AdminSignInPage() {
  const { t } = useTranslation()
  const emailId = useId()
  const passwordId = useId()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [idp, setIdp] = useState<AdminIdPInfo | null>(null)
  const [idpRequired, setIdpRequired] = useState(false)
  const [step, setStep] = useState<AdminLoginResult | null>(null)
  // After repeated failed sign-ins the API asks for a security check
  // (CAPTCHA_REQUIRED); it is then shown and its token sent along.
  const [captchaRequired, setCaptchaRequired] = useState(false)
  // A password was refused: the field says what is unusual about the next one.
  const [passwordRefused, setPasswordRefused] = useState(false)
  // Continue was pressed with a field empty.
  const [missing, setMissing] = useState(false)
  // Continue is live only once React runs the form: before that a click would
  // submit the server-rendered form natively and lose what was typed.
  const live = useSyncExternalStore(
    noopSubscribe,
    () => true,
    () => false
  )
  const signOutUnconfirmed =
    live && new URLSearchParams(window.location.search).get('reason') === SIGN_OUT_UNCONFIRMED
  const [captchaToken, setCaptchaToken] = useState('')
  const [captchaReset, setCaptchaReset] = useState(0)
  const { data: authProviders } = useAuthProviders(undefined, captchaRequired)

  useEffect(() => {
    let live = true
    adminIdPInfo()
      .then((info) => {
        if (live && info.enabled) setIdp(info)
      })
      .catch(() => undefined)
    return () => {
      live = false
    }
  }, [])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    // Continue stays enabled: a missing field is said under it and focused.
    if (!email.trim() || !password) {
      setMissing(true)
      document.getElementById(!email.trim() ? emailId : passwordId)?.focus()
      return
    }
    setMissing(false)
    setBusy(true)
    setError(null)
    try {
      setStep(await adminSignIn(email.trim(), password, captchaRequired ? captchaToken : undefined))
      setPassword('')
    } catch (err) {
      setPassword('')
      if (captchaRequired) setCaptchaReset((n) => n + 1)
      if (err instanceof AdminApiError && err.code === 'CAPTCHA_REQUIRED') {
        setCaptchaRequired(true)
        setError(t('admin.login.captchaRequired', 'Complete the security check and try again.'))
      } else if (err instanceof AdminApiError && err.status === 401) {
        setPasswordRefused(true)
        // The API gives one answer for every failed password sign-in. When an
        // identity provider is offered, the page adds the hint itself.
        if (idp) {
          setIdpRequired(true)
          setError(
            t(
              'admin.login.wrongCredentialsIdp',
              'Wrong email or password. Administrators sign in with the identity provider; password sign-in is for emergency accounts only.'
            )
          )
        } else {
          setError(t('admin.login.wrongCredentials', 'Wrong email or password.'))
        }
      } else {
        setError(
          adminErrorMessage(
            err,
            t('admin.login.unreachable', 'The console could not be reached.'),
            t
          )
        )
      }
    } finally {
      setBusy(false)
    }
  }

  const backToPassword = () => {
    setStep(null)
    setError(null)
  }

  const enrolling = step?.status === 'mfa_enrollment_required'

  return (
    <Card>
      <CardHeader>
        {/* The page's one heading: the card title alone is a plain block. */}
        <CardTitle>
          <h1 className="flex items-center gap-2 text-page">
            <ShieldCheck className="size-5 text-muted-foreground" />
            {t('admin.login.title', 'Platform administration')}
          </h1>
        </CardTitle>
        <CardDescription>
          {step
            ? enrolling
              ? t(
                  'admin.login.enroll',
                  'Set up two-step verification. It is required for every administrator.'
                )
              : t('admin.login.secondStep', 'Confirm it is you to continue.')
            : t('admin.login.description', 'Sign in to administer this installation.')}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {step ? (
          <SecondFactorStep
            step={step}
            disabled={busy}
            onSwitchAccount={backToPassword}
            onVerified={() => {
              // Full navigation so the new session cookies are used from the start.
              window.location.href = nextFromLocation()
            }}
          />
        ) : (
          <div className="space-y-4">
            {signOutUnconfirmed && !error && (
              <Alert data-testid="sign-out-unconfirmed">
                <AlertDescription>
                  {t(
                    'admin.login.signOutUnconfirmed',
                    'Signed out on this browser. The server could not confirm it. The session ends after 15 minutes without use. A platform owner can end it sooner under Sessions.'
                  )}
                </AlertDescription>
              </Alert>
            )}
            {idp && (
              <>
                <IdPSignInButton displayName={idp.display_name} next={nextFromLocation()} />
                <p className="text-center text-xs text-muted-foreground">
                  {t('admin.login.or', 'or sign in with your password')}
                </p>
              </>
            )}
            <form method="post" onSubmit={submit} className="space-y-3" noValidate>
              <div className="space-y-1.5">
                <Label htmlFor={emailId}>{t('admin.login.email', 'Email')}</Label>
                <Input
                  id={emailId}
                  type="email"
                  autoComplete="username"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  autoFocus={!idp}
                  aria-invalid={missing && !email.trim() ? true : undefined}
                  aria-describedby={missing && !email.trim() ? `${emailId}-error` : undefined}
                />
                {missing && !email.trim() && (
                  <p id={`${emailId}-error`} className="text-cap font-medium text-destructive">
                    {t('admin.login.emailRequired', 'Enter your email.')}
                  </p>
                )}
              </div>
              <div className="space-y-1.5">
                <Label htmlFor={passwordId}>{t('admin.login.password', 'Password')}</Label>
                <PasswordInput
                  id={passwordId}
                  autoComplete="current-password"
                  refused={passwordRefused}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  aria-invalid={missing && !password ? true : undefined}
                  aria-describedby={missing && !password ? `${passwordId}-error` : undefined}
                />
                {missing && !password && (
                  <p id={`${passwordId}-error`} className="text-cap font-medium text-destructive">
                    {t('admin.login.passwordRequired', 'Enter your password.')}
                  </p>
                )}
              </div>
              {captchaRequired && authProviders?.captcha_site_key && (
                <TurnstileWidget
                  siteKey={authProviders.captcha_site_key}
                  onToken={setCaptchaToken}
                  resetSignal={captchaReset}
                  failureHint={t(
                    'auth.captcha.waitHint',
                    'You can also sign in 15 minutes after the last failed attempt from this network.'
                  )}
                />
              )}
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              {idpRequired && idp && (
                <IdPSignInButton displayName={idp.display_name} next={nextFromLocation()} />
              )}
              <Button type="submit" className="w-full" disabled={busy || !live}>
                {busy && <Loader2 className="me-2 size-4 animate-spin" />}
                {t('admin.login.submit', 'Continue')}
              </Button>
            </form>
            {idp && (
              <p className="text-xs text-muted-foreground">
                {t(
                  'admin.login.breakGlassNote',
                  'Password sign-in is for emergency access accounts when the identity provider is required.'
                )}
              </p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
