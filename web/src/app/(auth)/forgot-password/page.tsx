'use client'

import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { Loader2 } from 'lucide-react'

import {
  EntryActions,
  EntryBackLink,
  EntryBanner,
  EntryCard,
  EntryHeader,
  EntrySubmit,
} from '@/components/entry'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'

import { forgotPasswordSchema, type ForgotPasswordInput } from '@/features/auth/schemas/auth.schema'
import { translatingResolver } from '@/features/auth/lib/translating-resolver'
import { forgotPasswordAction } from '@/features/auth/actions/local-auth-actions'
import { useEmailUnavailable, usePasswordPolicy } from '@/features/auth/api/use-auth-providers'
import { formatLinkLifetime } from '@/features/auth/lib/password-policy'
import { useTranslation } from '@/context/i18n-provider'
import { useAttempt } from '@/features/auth/hooks/use-attempt'
import { useTypedEarly } from '@/features/auth/hooks/use-typed-early'

export default function ForgotPasswordPage() {
  const { sending, attempt, whenIdle } = useAttempt()
  const [isSubmitted, setIsSubmitted] = useState(false)
  const [failed, setFailed] = useState(false)
  const passwordPolicy = usePasswordPolicy()
  const emailUnavailable = useEmailUnavailable()
  const { t } = useTranslation()

  const form = useForm<ForgotPasswordInput>({
    resolver: translatingResolver(zodResolver(forgotPasswordSchema), t),
    defaultValues: {
      email: '',
    },
  })

  // Typed or filled by a password manager before the page was live.
  const formRef = useTypedEarly((el) => {
    if (el.name in form.getValues())
      form.setValue(el.name as keyof ForgotPasswordInput, el.value, { shouldDirty: true })
  })

  function onSubmit(data: ForgotPasswordInput) {
    setFailed(false)
    attempt(async () => {
      const result = await forgotPasswordAction(data.email)
      // One message on the page itself, no toast: the "check your email" card
      // or the banner above the field (a toast also covered the title on phones).
      if (result.success) setIsSubmitted(true)
      else setFailed(true)
    })
  }

  // A server that cannot send email must not promise one: the person asks an
  // administrator, who can copy a reset link from the console or the
  // organization's settings.
  if (emailUnavailable) {
    return (
      <EntryCard>
        <EntryHeader title={t('auth.forgot.title', 'Forgot password')} />
        <EntryBanner
          tone="warn"
          role="note"
          title={t('auth.forgot.noEmailTitle', 'Password reset by email is not available')}
        >
          {t(
            'auth.forgot.noEmailBody',
            'This server cannot send email. Ask your administrator for a reset link.'
          )}
        </EntryBanner>
        <EntryActions>
          <EntryBackLink />
        </EntryActions>
      </EntryCard>
    )
  }

  if (isSubmitted) {
    return (
      <EntryCard>
        <EntryHeader
          title={t('auth.forgot.sentTitle', 'Check your email')}
          description={
            <>
              {t(
                'auth.forgot.sentBody',
                "If an account exists with the email you entered, we've sent a password reset link. Please check your inbox and spam folder."
              )}
              {passwordPolicy &&
                passwordPolicy.reset_link_valid_minutes > 0 &&
                ' ' +
                  t('auth.forgot.expiresIn', 'The link expires in {lifetime}.', {
                    lifetime: formatLinkLifetime(passwordPolicy.reset_link_valid_minutes, t),
                  })}
            </>
          }
        />
        <EntryActions>
          <EntryBackLink />
        </EntryActions>
      </EntryCard>
    )
  }

  return (
    <EntryCard>
      <EntryHeader
        title={t('auth.forgot.title', 'Forgot password')}
        description={t(
          'auth.forgot.description',
          "Enter your email address and we'll send you a link to reset your password."
        )}
      />
      <Form {...form}>
        {/* noValidate: a wrong address is said under the field in the app's
            language, as on the sign-in page, not in the browser's own bubble. */}
        <form
          ref={formRef}
          method="post"
          onSubmit={whenIdle(form.handleSubmit(onSubmit))}
          aria-busy={sending || undefined}
          className="flex flex-col gap-3.5"
          noValidate
        >
          {failed && (
            <EntryBanner tone="danger" role="alert">
              {t('auth.forgot.failed', 'Something went wrong')}
            </EntryBanner>
          )}
          <FormField
            control={form.control}
            name="email"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('auth.forgot.email', 'Email')}</FormLabel>
                <FormControl>
                  <Input
                    placeholder="name@example.com"
                    type="email"
                    autoComplete="email"
                    readOnly={sending}
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          <EntryActions>
            <EntrySubmit disabled={sending}>
              {sending && <Loader2 aria-hidden className="size-4 animate-spin" />}
              {t('auth.forgot.submit', 'Send reset link')}
            </EntrySubmit>
            <EntryBackLink />
          </EntryActions>
        </form>
      </Form>
    </EntryCard>
  )
}
