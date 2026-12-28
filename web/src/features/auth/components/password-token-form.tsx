/**
 * Choose a password from a one-time token.
 *
 * Two flows share this form and the same API call
 * (POST /auth/reset-password {token, new_password, email}):
 * - "reset": the forgot-password email link (/reset-password#token=...&email=...)
 * - "setup": the one-time link an administrator gives a user they created
 *   (/set-password#token=...&email=...)
 * Only the wording and the "get a new link" advice differ.
 */

'use client'

import { useId, useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import Link from '@/components/link'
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
import { Button } from '@/components/ui/button'
import { TextLink } from '@/components/ui/text-link'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { PasswordInput } from '@/components/password-input'
import { useTranslation } from '@/context/i18n-provider'
import { useAttempt } from '../hooks/use-attempt'
import { useTypedEarly } from '../hooks/use-typed-early'
import { safeHref } from '@/lib/safe-href'

import { resetPasswordSchema, type ResetPasswordInput } from '../schemas/auth.schema'
import { authErrorText } from '../lib/auth-error-codes'
import { translatingResolver } from '../lib/translating-resolver'
import { RevokeApiKeysOption } from './revoke-api-keys-option'
import { resetPasswordAction } from '../actions/local-auth-actions'
import { useEmailUnavailable, usePasswordPolicy } from '../api/use-auth-providers'
import { passwordPolicyIssue } from '../lib/password-policy'
import { PasswordPolicyHint } from './password-policy-hint'

export type PasswordTokenMode = 'reset' | 'setup'

interface ModeCopy {
  title: string
  description: string
  submit: string
  successTitle: string
  successDescription: string
  invalidTitle: string
  invalidDescription: string
  /**
   * Where to get a new link; null when only an administrator can issue one.
   * A reset link on a server that cannot send email is also null (useModeCopy),
   * so the page never sends the visitor to a form that cannot help.
   */
  newLink: { href: string; label: string } | null
  /** Who issues a new link when the visitor cannot request one here. */
  newLinkHint: string
}

export const PASSWORD_TOKEN_COPY: Record<PasswordTokenMode, ModeCopy> = {
  reset: {
    title: 'Reset password',
    description: 'Enter your new password below.',
    submit: 'Reset password',
    successTitle: 'Password reset',
    successDescription:
      'Your password has been updated. Your sessions were signed out and connected apps were revoked. You can now sign in with your new password.',
    invalidTitle: 'This reset link does not work',
    invalidDescription: 'The link is incomplete or no longer works. Request a new one.',
    newLink: { href: '/forgot-password', label: 'Request a new reset link' },
    newLinkHint: 'This server cannot send email. Ask your administrator for a new reset link.',
  },
  setup: {
    title: 'Set your password',
    description: 'Your administrator created an account for you. Choose a password to sign in.',
    submit: 'Set password',
    successTitle: 'Password set',
    successDescription: 'Your password is set. Sign in to continue.',
    invalidTitle: 'This setup link does not work',
    invalidDescription:
      'The link is incomplete or no longer works. Ask your administrator for a new one.',
    newLink: null,
    newLinkHint: 'Setup links work once and expire. Ask your administrator for a new one.',
  },
}

/** Translates a mode's copy; the English text in PASSWORD_TOKEN_COPY is the fallback. */
function useModeCopy(mode: PasswordTokenMode): ModeCopy {
  const { t } = useTranslation()
  const emailUnavailable = useEmailUnavailable()
  const c = PASSWORD_TOKEN_COPY[mode]
  // No email on this server: a new reset link only comes from an administrator.
  const newLink = emailUnavailable ? null : c.newLink
  const k = (field: string, fallback: string) =>
    fallback ? t(`auth.passwordToken.${mode}.${field}`, fallback) : fallback
  return {
    title: k('title', c.title),
    description: k('description', c.description),
    submit: k('submit', c.submit),
    successTitle: k('successTitle', c.successTitle),
    successDescription: k('successDescription', c.successDescription),
    invalidTitle: k('invalidTitle', c.invalidTitle),
    invalidDescription:
      c.newLink && !newLink
        ? k('newLinkHint', c.newLinkHint)
        : k('invalidDescription', c.invalidDescription),
    newLink: newLink ? { href: newLink.href, label: k('newLinkLabel', newLink.label) } : null,
    newLinkHint: k('newLinkHint', c.newLinkHint),
  }
}

/** The API's codes for a link that is expired, used or not valid. */
const STALE_LINK_CODES: ReadonlySet<string> = new Set([
  'INVALID_RESET_TOKEN',
  'INVALID_VERIFICATION_TOKEN',
  'TOKEN_INVALID',
])

function isStaleLinkError(code: string | null) {
  return code !== null && STALE_LINK_CODES.has(code)
}

interface PasswordTokenFormProps {
  mode: PasswordTokenMode
  token: string
  /** The account the link names; empty for a link that names none. */
  email?: string
}

export function PasswordTokenForm({ mode, token, email }: PasswordTokenFormProps) {
  const copy = useModeCopy(mode)

  if (!token) {
    return (
      <EntryLinkProblem
        title={copy.invalidTitle}
        description={copy.invalidDescription}
        action={
          copy.newLink && (
            <Button variant="signal" asChild>
              <Link href={copy.newLink.href}>{copy.newLink.label}</Link>
            </Button>
          )
        }
      />
    )
  }

  // The page reads the token from the URL after hydration, so the first render
  // has none. Mount the form only once the token is known (keyed by it), so the
  // form state carries the real token instead of the empty first-render value.
  return <TokenPasswordForm key={token} mode={mode} token={token} email={email} />
}

function TokenPasswordForm({ mode, token, email }: PasswordTokenFormProps) {
  const emailId = useId()
  const copy = useModeCopy(mode)
  const { t } = useTranslation()
  const { sending, attempt, whenIdle } = useAttempt()
  const [isSuccess, setIsSuccess] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [errorCode, setErrorCode] = useState<string | null>(null)
  const [revokeKeys, setRevokeKeys] = useState(true)

  const passwordPolicy = usePasswordPolicy()
  const form = useForm<ResetPasswordInput>({
    resolver: translatingResolver(zodResolver(resetPasswordSchema), t),
    defaultValues: { password: '', confirmPassword: '', token },
  })

  // Typed or filled by a password manager before the page was live.
  const formRef = useTypedEarly((el) => {
    if (el.name in form.getValues())
      form.setValue(el.name as keyof ResetPasswordInput, el.value, { shouldDirty: true })
  })

  function onSubmit(data: ResetPasswordInput) {
    setError(null)
    setErrorCode(null)
    const issue = passwordPolicy && passwordPolicyIssue(data.password, passwordPolicy, t)
    if (issue) {
      form.setError('password', { message: issue })
      return
    }
    attempt(async () => {
      const result = await resetPasswordAction(
        data.token,
        data.password,
        mode === 'reset' && revokeKeys,
        email || undefined
      )
      if (result.success) {
        // The success card says it; a toast on top would say it twice.
        setIsSuccess(true)
      } else {
        // The words come from the API's code; the server's sentence is never shown.
        const code = 'code' in result && typeof result.code === 'string' ? result.code : null
        const errorMessage = authErrorText(
          code,
          t,
          t(`auth.passwordToken.${mode}.failed`, `${PASSWORD_TOKEN_COPY[mode].submit} failed`)
        )
        // The inline banner is the one message: a toast too said it twice and,
        // on a phone, covered the page title.
        setError(errorMessage)
        setErrorCode(code)
      }
    })
  }

  if (isSuccess) {
    return (
      <EntryCard>
        <EntryHeader title={copy.successTitle} />
        <EntryBanner tone="ok">{copy.successDescription}</EntryBanner>
        <EntryActions>
          <Button variant="signal" asChild>
            {/* Signing in is the next step, not a way back. */}
            <Link href="/login">{t('auth.passwordToken.signIn', 'Sign in')}</Link>
          </Button>
        </EntryActions>
      </EntryCard>
    )
  }

  return (
    <EntryCard>
      <EntryHeader title={copy.title} description={copy.description} />
      <Form {...form}>
        <form
          ref={formRef}
          method="post"
          onSubmit={whenIdle(form.handleSubmit(onSubmit))}
          aria-busy={sending || undefined}
          className="flex flex-col gap-3.5"
        >
          {error &&
            (isStaleLinkError(errorCode) && !copy.newLink ? (
              // A setup link only comes from an administrator: say so instead of
              // the generic "request a new one", which has no page to go to.
              <EntryBanner tone="danger" role="alert" title={copy.invalidTitle}>
                <p>{copy.newLinkHint}</p>
              </EntryBanner>
            ) : (
              <EntryBanner tone="danger" role="alert">
                <p>{error}</p>
                {isStaleLinkError(errorCode) && copy.newLink && (
                  <TextLink href={safeHref(copy.newLink.href)} variant="inline">
                    {copy.newLink.label}
                  </TextLink>
                )}
              </EntryBanner>
            ))}

          {email && (
            // Read only: the link decides the account. The password manager
            // stores the new password under this name.
            <div className="grid gap-2">
              <Label htmlFor={emailId}>{t('auth.login.email', 'Email')}</Label>
              <Input id={emailId} autoComplete="username" value={email} readOnly />
            </div>
          )}

          <FormField
            control={form.control}
            name="password"
            render={({ field }) => (
              <FormItem>
                <FormLabel>
                  {mode === 'setup'
                    ? t('auth.passwordToken.password', 'Password')
                    : t('auth.passwordToken.newPassword', 'New password')}
                </FormLabel>
                <FormControl>
                  <PasswordInput
                    placeholder={
                      mode === 'setup'
                        ? t('auth.passwordToken.choosePassword', 'Choose a password')
                        : t('auth.passwordToken.enterNewPassword', 'Enter new password')
                    }
                    autoComplete="new-password"
                    choosing
                    readOnly={sending}
                    {...field}
                  />
                </FormControl>
                <PasswordPolicyHint />
                <FormMessage />
              </FormItem>
            )}
          />

          <FormField
            control={form.control}
            name="confirmPassword"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('auth.passwordToken.confirmPassword', 'Confirm password')}</FormLabel>
                <FormControl>
                  <PasswordInput
                    placeholder={t('auth.passwordToken.confirmPassword', 'Confirm password')}
                    autoComplete="new-password"
                    readOnly={sending}
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          {mode === 'reset' && (
            <RevokeApiKeysOption
              id="reset-revoke-keys"
              checked={revokeKeys}
              onCheckedChange={setRevokeKeys}
              disabled={sending}
            />
          )}

          <EntryActions>
            <EntrySubmit disabled={sending}>
              {sending ? <Loader2 aria-hidden className="size-4 animate-spin" /> : null}
              {copy.submit}
            </EntrySubmit>
            <EntryBackLink />
          </EntryActions>
        </form>
      </Form>
    </EntryCard>
  )
}
