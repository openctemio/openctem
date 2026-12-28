'use client'

import { useState, useTransition } from 'react'
import { Loader2 } from 'lucide-react'
import {
  EntryActions,
  EntryBackLink,
  EntryBanner,
  EntryCard,
  EntryHeader,
  EntryLinkProblem,
  EntrySubmit,
} from '@/components/entry'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { submitAccessRequestAction } from '../actions/local-auth-actions'
import { useAuthProviders, useEmailUnavailable } from '../api/use-auth-providers'
import { TurnstileWidget } from './turnstile-widget'
import { isSignupNotAvailable } from '../lib/signup-outcome'
import { authErrorText } from '../lib/auth-error-codes'
import { useTypedEarly } from '../hooks/use-typed-early'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'

const MAX_COMPANY = 200
const MAX_NOTE = 1000

/**
 * Request access (sign-up closed, requests allowed). The answer is the same
 * whatever happens to the request, so the page never says whether the email
 * or the company is known.
 */
export function RequestAccessForm() {
  const { t } = useTranslation()
  const [company, setCompany] = useState('')
  const [email, setEmail] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [companyError, setCompanyError] = useState<string | null>(null)
  const [emailError, setEmailError] = useState<string | null>(null)
  const [sent, setSent] = useState(false)
  const [isPending, startTransition] = useTransition()
  const { data: authProviders } = useAuthProviders()
  const noEmail = useEmailUnavailable()
  const captchaSiteKey = authProviders?.captcha_site_key ?? ''
  const [captchaToken, setCaptchaToken] = useState('')
  const [captchaReset, setCaptchaReset] = useState(0)

  // Typed or filled by a password manager before the page was live.
  const formRef = useTypedEarly((field) => {
    if (field.id === 'ra-company') setCompany(field.value)
    if (field.id === 'ra-email') setEmail(field.value)
    if (field.id === 'ra-note') setNote(field.value)
  })

  const valid =
    company.trim().length > 0 &&
    company.length <= MAX_COMPANY &&
    note.length <= MAX_NOTE &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) &&
    (!captchaSiteKey || captchaToken !== '')

  function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = e.currentTarget
    const missingCompany =
      company.trim().length === 0
        ? t('auth.requestAccess.companyRequired', 'Enter your company name.')
        : null
    const badEmail = !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())
      ? t('auth.requestAccess.emailInvalid', 'Enter a work email, like name@example.com.')
      : null
    setCompanyError(missingCompany)
    setEmailError(badEmail)
    if (missingCompany || badEmail) {
      focusFirstInvalid(form)
      return
    }
    if (!valid) {
      setError(t('auth.captcha.failed', 'Complete the security check and try again.'))
      return
    }
    setError(null)
    startTransition(async () => {
      const res = await submitAccessRequestAction({
        company: company.trim(),
        email: email.trim(),
        note: note.trim(),
        captchaToken: captchaToken || undefined,
      })
      if (captchaSiteKey) setCaptchaReset((n) => n + 1)
      if (res.success) {
        setSent(true)
      } else if (isSignupNotAvailable(res.code)) {
        setError(t('auth.requestAccess.closed', 'Requests are not accepted at the moment.'))
      } else if (res.code === 'CAPTCHA_FAILED') {
        setError(t('auth.captcha.failed', 'Complete the security check and try again.'))
      } else {
        // The words come from the API's code; the server's sentence is never shown.
        setError(
          authErrorText(
            res.code,
            t,
            t('auth.requestAccess.failed', 'Could not send the request. Try again in a minute.')
          )
        )
      }
    })
  }

  const companyField = fieldErrorProps('ra-company', companyError)
  const emailField = fieldErrorProps('ra-email', emailError)

  if (sent) {
    return (
      <EntryCard>
        <EntryHeader title={t('auth.requestAccess.title', 'Request access')} />
        <EntryBanner tone="ok">
          {noEmail ? (
            <p>
              {t(
                'auth.requestAccess.sentNoEmail',
                'Thanks. The administrators have your request. This server cannot send email, so ask them for the answer.'
              )}
            </p>
          ) : (
            <>
              <p>
                {t(
                  'auth.requestAccess.sent',
                  'Thanks. If your request is approved, you will get an email at the address you entered.'
                )}
              </p>
              <p>
                {t(
                  'auth.requestAccess.checkEmail',
                  'If email is set up, we sent you a link to confirm the request.'
                )}
              </p>
            </>
          )}
        </EntryBanner>
        <EntryActions>
          <EntryBackLink />
        </EntryActions>
      </EntryCard>
    )
  }

  // The installation's public answer already says whether requests are
  // taken: say so before anyone fills the form in. Unknown (still loading,
  // or the answer failed) keeps the form; the API decides on submit.
  if (authProviders && authProviders.request_access !== true) {
    const signUp = authProviders.registration_enabled === true
    return (
      <EntryLinkProblem
        title={
          signUp
            ? t('auth.requestAccess.signUpInsteadTitle', 'Sign up instead')
            : t('auth.requestAccess.closedTitle', 'Requests are not accepted')
        }
        description={
          signUp
            ? t(
                'auth.requestAccess.signUpInsteadBody',
                'This installation takes sign-ups, not access requests. Create your account and your organization yourself.'
              )
            : t(
                'auth.requestAccess.closedBody',
                'This installation does not take access requests at the moment. If someone invited you, use the link in the invitation e-mail.'
              )
        }
        action={
          signUp ? (
            <Button variant="signal" asChild>
              <Link href="/register">{t('auth.requestAccess.signUpInsteadCta', 'Sign up')}</Link>
            </Button>
          ) : undefined
        }
      />
    )
  }

  return (
    <EntryCard>
      <EntryHeader
        title={t('auth.requestAccess.title', 'Request access')}
        description={t(
          'auth.requestAccess.description',
          'Tell us about your organization. An administrator reviews every request.'
        )}
      />
      <form
        ref={formRef}
        method="post"
        onSubmit={onSubmit}
        className="flex flex-col gap-3.5"
        noValidate
      >
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="ra-company">{t('auth.requestAccess.company', 'Company')}</Label>
          <Input
            id="ra-company"
            value={company}
            onChange={(e) => {
              setCompany(e.target.value)
              setCompanyError(null)
            }}
            maxLength={MAX_COMPANY}
            autoComplete="organization"
            required
            {...companyField.control}
          />
          <FieldError {...companyField.message} />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="ra-email">{t('auth.requestAccess.email', 'Work email')}</Label>
          <Input
            id="ra-email"
            type="email"
            value={email}
            onChange={(e) => {
              setEmail(e.target.value)
              setEmailError(null)
            }}
            autoComplete="email"
            required
            {...emailField.control}
          />
          <FieldError {...emailField.message} />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="ra-note">
            {t('auth.requestAccess.note', 'What would you like to use it for? (optional)')}
          </Label>
          <Textarea
            id="ra-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={MAX_NOTE}
            rows={3}
          />
        </div>
        {captchaSiteKey && (
          <TurnstileWidget
            siteKey={captchaSiteKey}
            onToken={setCaptchaToken}
            resetSignal={captchaReset}
          />
        )}
        {error && (
          <EntryBanner tone="danger" role="alert">
            {error}
          </EntryBanner>
        )}
        <EntryActions>
          <EntrySubmit disabled={isPending}>
            {isPending && <Loader2 aria-hidden className="size-4 animate-spin" />}
            {t('auth.requestAccess.submit', 'Send request')}
          </EntrySubmit>
          <EntryBackLink />
        </EntryActions>
      </form>
    </EntryCard>
  )
}
