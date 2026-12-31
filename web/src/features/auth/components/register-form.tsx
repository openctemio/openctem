/**
 * Register Form Component
 *
 * Handles user registration with support for:
 * - Local auth (email/password) via backend API
 * - Social auth (Google, GitHub, Microsoft) via OAuth2
 */

'use client'

import { authErrorText } from '@/features/auth/lib/auth-error-codes'
import { loginErrorMessage } from '@/features/auth/lib/login-error'
import {
  NOT_SET_UP_PATH,
  SSO_REQUIRED,
  isSignupNotAvailable,
} from '@/features/auth/lib/signup-outcome'
import { useTranslation } from '@/context/i18n-provider'
import { useEffect, useMemo, useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { useRouter, useSearchParams } from 'next/navigation'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { cn } from '@/lib/utils'
import { TextLink } from '@/components/ui/text-link'
import { EntrySubmit } from '@/components/entry'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { PasswordInput } from '@/components/password-input'
import { SocialProviderButtons } from './social-provider-buttons'

// Import schema and server actions
import { registerSchema, type RegisterInput } from '../schemas/auth.schema'
import { translatingResolver } from '../lib/translating-resolver'
import { passwordPolicyIssue } from '../lib/password-policy'
import { PasswordPolicyHint } from './password-policy-hint'
import { registerAction } from '../actions/local-auth-actions'
import { TurnstileWidget } from './turnstile-widget'
import { initiateSocialLogin, type SocialProvider } from '../actions/social-auth-actions'
import { isHttpsUrl } from '@/lib/redirect'
import { useAuthProviders } from '../api/use-auth-providers'
import { invitationTokenFromReturnTo } from '../lib/self-register'
import { identityProviderLabel } from '@/lib/identity-provider-label'
import { useAttempt } from '../hooks/use-attempt'
import { useTypedEarly } from '../hooks/use-typed-early'
import { useRetryCountdown } from '../hooks/use-retry-countdown'

// ============================================
// TYPES
// ============================================

interface RegisterFormProps extends React.HTMLAttributes<HTMLFormElement> {
  /**
   * URL to redirect to after successful registration
   * @default '/login'
   */
  redirectTo?: string

  /**
   * URL to redirect to after social login (which signs in directly)
   * @default '/'
   */
  socialRedirectTo?: string

  /**
   * Whether to show social login buttons (Google, GitHub, Microsoft)
   * @default true
   */
  showSocialLogin?: boolean
}

// ============================================
// COMPONENT
// ============================================

export function RegisterForm({
  className,
  redirectTo = '/login',
  socialRedirectTo = '/',
  showSocialLogin = true,
  ...props
}: RegisterFormProps) {
  const { sending, attempt, whenIdle } = useAttempt()
  const [loadingProvider, setLoadingProvider] = useState<SocialProvider | null>(null)
  const router = useRouter()
  const searchParams = useSearchParams()

  // Only buttons that lead somewhere: the API says which providers are live
  // (SocialProviderButtons keeps their place while it answers).
  const { data: authProviders, error: authProvidersError } = useAuthProviders()
  const passwordPolicy = authProviders?.password_policy
  const captchaSiteKey = authProviders?.captcha_site_key ?? ''
  const [captchaToken, setCaptchaToken] = useState('')
  const [captchaReset, setCaptchaReset] = useState(0)

  // Error code from an OAuth callback. Only a known code's message is shown,
  // never the raw parameter, and once per value (this ran on every render).
  const errorParam = searchParams.get('error')
  const { t, locale } = useTranslation()
  const loginError = errorParam ? loginErrorMessage(errorParam) : null
  const errorMessage = loginError ? t(loginError.key, loginError.fallback) : null
  useEffect(() => {
    if (errorMessage) toast.error(errorMessage)
  }, [errorMessage])

  // Pre-fill the email field when the user arrives from an invitation
  // link. The invitation page redirects to /login?email=alice@co.com&
  // returnTo=/invitations, and the "Create Account" link on
  // the login page preserves the email param. Without this the user
  // has to manually re-type the exact email the invitation was sent
  // to — error-prone and high friction.
  const prefillEmail = searchParams.get('email') ?? ''

  // Extract the invitation token from the returnTo param if it points
  // at an invitation page. The backend uses this to apply the inviting
  // tenant's email-verification rule (e.g. "never") to the new user
  // instead of falling back to the platform default. Without this,
  // setting EmailVerificationMode=never on a tenant has no effect for
  // brand-new users who don't yet have a membership in any tenant.
  //
  // With open registration disabled (the default), this token is also what
  // lets an invited person create their account at all.
  const returnTo = searchParams.get('returnTo')
  const invitationToken = useMemo(() => invitationTokenFromReturnTo(returnTo), [returnTo])
  const invitedEmail = !!invitationToken && prefillEmail !== ''

  // Form setup with centralized schema
  const form = useForm<RegisterInput>({
    resolver: translatingResolver(zodResolver(registerSchema), t),
    defaultValues: {
      firstName: '',
      lastName: '',
      email: prefillEmail,
      password: '',
      confirmPassword: '',
    },
  })

  // Typed or filled by a password manager before the page was live.
  const formRef = useTypedEarly((el) => {
    if (el.name in form.getValues())
      form.setValue(el.name as keyof RegisterInput, el.value, { shouldDirty: true })
  })

  /**
   * Handle form submission for local auth
   */
  const retryCountdown = useRetryCountdown()

  function onSubmit(data: RegisterInput) {
    const issue = passwordPolicy && passwordPolicyIssue(data.password, passwordPolicy, t)
    if (issue) {
      form.setError('password', { message: issue })
      return
    }
    if (captchaSiteKey && !captchaToken) {
      toast.error(t('auth.captcha.required', 'Complete the security check first.'))
      return
    }
    attempt(async () => {
      const result = await registerAction({
        email: data.email,
        password: data.password,
        firstName: data.firstName,
        lastName: data.lastName,
        invitationToken,
        captchaToken: captchaToken || undefined,
      })
      // A token works once: ask for a fresh one whatever happened.
      if (captchaSiteKey) setCaptchaReset((n) => n + 1)

      if (result.success) {
        // The server's sentence is English: the text comes from the key that
        // matches what it says (verify by email, or sign in now).
        toast.success(
          /verify/i.test(result.message ?? '') || !result.message
            ? t(
                'auth.register.success',
                'Account created. Check your email to verify your account.'
              )
            : t('auth.register.signInNow', 'Registration received. You can now sign in.')
        )
        // Invited: sign in and land back on the invitation to accept it.
        router.push(
          invitationToken && returnTo
            ? `/login?returnTo=${encodeURIComponent(returnTo)}&email=${encodeURIComponent(data.email)}&registered=1`
            : redirectTo
        )
        return 'leaving'
      } else if (isSignupNotAvailable(result.code)) {
        // The sign-up policy refused: the one "not set up" page.
        router.push(NOT_SET_UP_PATH)
        return 'leaving'
      } else if (result.code === SSO_REQUIRED) {
        // The organization that owns this domain requires its SSO: email-first
        // sign-in sends the person to it.
        toast.info(t('auth.register.ssoRequired'))
        router.push(`/login?email=${encodeURIComponent(data.email)}`)
        return 'leaving'
      } else if (result.code === 'RATE_LIMIT_EXCEEDED' && result.retryAfter) {
        // Too many tries: the button waits for the time the server named.
        retryCountdown.start(result.retryAfter)
        toast.error(authErrorText(result.code, t, t('auth.register.failed', 'Registration failed')))
      } else if (result.code === 'CAPTCHA_FAILED') {
        toast.error(t('auth.captcha.failed', 'Complete the security check and try again.'))
      } else {
        toast.error(authErrorText(result.code, t, t('auth.register.failed', 'Registration failed')))
      }
    })
  }

  /**
   * Handle social login (Google, GitHub, Microsoft)
   * Social login also handles registration - creates account if doesn't exist
   */
  async function handleSocialLogin(provider: SocialProvider) {
    setLoadingProvider(provider)
    try {
      const res = await initiateSocialLogin(provider, socialRedirectTo)
      if (!res.ok || !isHttpsUrl(res.url)) throw new Error('start_failed')
      // Keep the loading state: the page is leaving for the provider.
      window.location.assign(res.url)
    } catch (error) {
      setLoadingProvider(null)
      console.error(`Social login error (${provider}):`, error)
      toast.error(
        t('auth.register.providerFailed', 'Could not sign up with {provider}. Try again.', {
          provider: identityProviderLabel(provider, t),
        })
      )
    }
  }

  const isLoading = sending || loadingProvider !== null
  const waiting = retryCountdown.secondsLeft > 0

  // Vietnamese writes the family name first (Họ, then Tên): the fields follow
  // that order in the page and in the keyboard order alike.
  const firstNameField = (
    <FormField
      key="firstName"
      control={form.control}
      name="firstName"
      render={({ field }) => (
        <FormItem>
          <FormLabel>{t('auth.register.firstName', 'First name')}</FormLabel>
          <FormControl>
            <Input
              placeholder={t('auth.register.firstNamePlaceholder', 'John')}
              autoComplete="given-name"
              readOnly={isLoading}
              {...field}
            />
          </FormControl>
          <FormMessage />
        </FormItem>
      )}
    />
  )
  const lastNameField = (
    <FormField
      key="lastName"
      control={form.control}
      name="lastName"
      render={({ field }) => (
        <FormItem>
          <FormLabel>{t('auth.register.lastName', 'Last name')}</FormLabel>
          <FormControl>
            <Input
              placeholder={t('auth.register.lastNamePlaceholder', 'Doe')}
              autoComplete="family-name"
              readOnly={isLoading}
              {...field}
            />
          </FormControl>
          <FormMessage />
        </FormItem>
      )}
    />
  )
  const nameFields =
    locale === 'vi' ? [lastNameField, firstNameField] : [firstNameField, lastNameField]

  return (
    <Form {...form}>
      <form
        ref={formRef}
        method="post"
        onSubmit={whenIdle(form.handleSubmit(onSubmit))}
        aria-busy={sending || undefined}
        className={cn('flex flex-col gap-3.5', className)}
        noValidate
        {...props}
      >
        {/* Name Fields */}
        <div className="grid grid-cols-[repeat(auto-fit,minmax(9rem,1fr))] gap-3">{nameFields}</div>

        {/* Email Field */}
        <FormField
          control={form.control}
          name="email"
          render={({ field }) => (
            <FormItem>
              <FormLabel>{t('auth.register.email', 'Email')}</FormLabel>
              <FormControl>
                <Input
                  placeholder="name@example.com"
                  type="email"
                  autoComplete="email"
                  // An invitation is bound to its address: shown, not editable.
                  readOnly={isLoading || invitedEmail}
                  {...field}
                />
              </FormControl>
              {invitedEmail && (
                <p className="text-dense text-muted-foreground">
                  {t('auth.register.invitedEmail', 'This invitation is for this address.')}{' '}
                  <TextLink href="/login" variant="inline">
                    {t('auth.register.invitedOther', 'Not you? Sign in with a different account.')}
                  </TextLink>
                </p>
              )}
              <FormMessage />
            </FormItem>
          )}
        />

        {/* Password Field */}
        <FormField
          control={form.control}
          name="password"
          render={({ field }) => (
            <FormItem>
              <FormLabel>{t('auth.register.password', 'Password')}</FormLabel>
              <FormControl>
                <PasswordInput
                  placeholder={t('auth.register.passwordPlaceholder', 'Create a password')}
                  autoComplete="new-password"
                  choosing
                  readOnly={isLoading}
                  {...field}
                />
              </FormControl>
              <PasswordPolicyHint />
              <FormMessage />
            </FormItem>
          )}
        />

        {/* Confirm Password Field */}
        <FormField
          control={form.control}
          name="confirmPassword"
          render={({ field }) => (
            <FormItem>
              <FormLabel>{t('auth.register.confirmPassword', 'Confirm password')}</FormLabel>
              <FormControl>
                <PasswordInput
                  placeholder={t('auth.register.confirmPlaceholder', 'Confirm your password')}
                  autoComplete="new-password"
                  readOnly={isLoading}
                  {...field}
                />
              </FormControl>
              <FormMessage />
            </FormItem>
          )}
        />

        {captchaSiteKey && (
          <TurnstileWidget
            siteKey={captchaSiteKey}
            onToken={setCaptchaToken}
            resetSignal={captchaReset}
          />
        )}

        {/* Submit Button */}
        <EntrySubmit disabled={isLoading || waiting}>
          {sending ? <Loader2 aria-hidden className="size-4 animate-spin" /> : null}
          {waiting
            ? t('auth.register.retryIn', 'Try again in {seconds} s', {
                seconds: retryCountdown.secondsLeft,
              })
            : t('auth.register.submit', 'Create account')}
        </EntrySubmit>

        {/* Social sign-up after the form, as on sign-in; the block keeps its
            place while the providers answer loads. */}
        {showSocialLogin && (
          <SocialProviderButtons
            providers={authProviders}
            failed={!!authProvidersError}
            divider={t('auth.register.orContinueWith', 'Or sign up with')}
            disabled={isLoading}
            loadingProvider={loadingProvider}
            onSelect={handleSocialLogin}
          />
        )}
      </form>
    </Form>
  )
}
